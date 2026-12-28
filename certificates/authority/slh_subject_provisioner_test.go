// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	authorityconfig "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Exercise the authority after credential verification. A concrete
// provisioner in a list of signing options is not an SLH enrollment grant.
func TestSLHSubjectProvisionerBoundary(t *testing.T) {
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: "Test issuing CA"}, SerialNumber: big.NewInt(1),
		IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	store, err := db.New(&db.Config{Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "ca.db")})
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewEmbedded(WithX509RootBundle(caPEM), WithX509Signer(root, signer), WithDatabase(store))
	if err != nil {
		t.Fatal(errors.Join(err, store.Shutdown()))
	}
	t.Cleanup(func() {
		if err := a.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	der, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "host.example.org"},
		DNSNames: []string{"host.example.org"},
	}, key, issuerDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	request, err := casapi.ParseSLHRequest(der, issuerDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	ctx := provisioner.NewContextWithMethod(t.Context(), provisioner.SignMethod)
	config, err := a.generateProvisionerConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tokenKey := &jose.JSONWebKey{Key: credential, KeyID: rand.Text(), Algorithm: string(jose.ES256), Use: "sig"}
	jwkPublic := tokenKey.Public()
	jwk := &provisioner.JWK{Type: "JWK", Name: "test-jwk", Key: &jwkPublic}
	scep := &provisioner.SCEP{Type: "SCEP", Name: "test-scep"}
	order := &provisioner.ACME{Type: "ACME", Name: "test-acme"}
	x5c := &provisioner.X5C{Type: "X5C", Name: "test-x5c", Roots: caPEM}
	for _, p := range []provisioner.Interface{scep, order, x5c, jwk} {
		if err := p.Init(config); err != nil {
			t.Fatal(err)
		}
		if err := a.provisioners.Store(p); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("active-jwk", func(t *testing.T) {
		ott, err := generateToken("host.example.org", jwk.Name, config.Audiences.Sign[0],
			[]string{"host.example.org"}, time.Now(), tokenKey)
		if err != nil {
			t.Fatal(err)
		}
		opts, err := a.Authorize(ctx, ott)
		if err != nil {
			t.Fatal("JWK authorization failed")
		}
		chain, err := a.SignSLHWithContext(ctx, request, provisioner.SignOptions{}, opts...)
		if err != nil || len(chain) != 2 || composite.CheckMixedIssuer(chain[0].RawDER(), raw, issuerDERLimits) != nil {
			t.Fatalf("valid JWK SLH enrollment failed: %v", err)
		}
	})
	assertForbidden := func(t *testing.T, opts ...provisioner.SignOption) {
		t.Helper()
		chain, signErr := a.SignSLHWithContext(ctx, request, provisioner.SignOptions{}, opts...)
		var status interface{ StatusCode() int }
		if len(chain) != 0 || !errors.As(signErr, &status) || status.StatusCode() != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 before issuance, got chain length %d and error %v", len(chain), signErr)
		}
	}
	for _, p := range []provisioner.Interface{scep, order} {
		t.Run(p.GetType().String()+"-direct", func(t *testing.T) {
			opts, err := p.AuthorizeSign(ctx, "")
			if err != nil {
				t.Fatal(err)
			}
			assertForbidden(t, opts...)
		})
	}
	noop, ok := a.provisioners.LoadByCertificate(&x509.Certificate{})
	if !ok {
		t.Fatal("missing extension-free provisioner")
	}
	validity := provisioner.CertificateModifierFunc(func(cert *x509.Certificate, _ provisioner.SignOptions) error {
		cert.NotBefore = now.Add(-time.Minute)
		cert.NotAfter = now.Add(time.Hour)
		return nil
	})
	for name, p := range map[string]provisioner.Interface{
		"oidc":          &provisioner.OIDC{},
		"gcp":           &provisioner.GCP{},
		"aws":           &provisioner.AWS{},
		"azure":         &provisioner.Azure{},
		"k8ssa":         &provisioner.K8sSA{},
		"nebula":        &provisioner.Nebula{},
		"sshpop":        &provisioner.SSHPOP{},
		"scep":          scep,
		"noop":          noop,
		"typed-nil-x5c": (*provisioner.X5C)(nil),
		"disabled":      provisioner.Uninitialized{Interface: x5c, Reason: errors.New("disabled")},
		"foreign-x5c":   &provisioner.X5C{Type: "X5C", Name: x5c.Name, Roots: caPEM},
	} {
		t.Run(name, func(t *testing.T) {
			assertForbidden(t, p, validity)
			if a.activeSLHHolder("classic", p) {
				t.Fatal("unexpected SLH renewal grant")
			}
			if err := a.authorizeSignatureSubject("classic", key.Public(), p); err == nil {
				t.Fatal("non-authorizing provisioner permitted an SLH key")
			}
		})
	}
	t.Run("absent", func(t *testing.T) { assertForbidden(t, validity) })
	t.Run("active-x5c", func(t *testing.T) {
		assertForbidden(t, x5c, validity)
		if a.activeSLHHolder("ML-DSA-44", x5c) || a.activeSLHHolder("classic", order) {
			t.Fatal("issuer or ACME renewal scope widened")
		}
		if !a.activeSLHHolder("classic", jwk) || !a.activeSLHHolder(profile.String(), x5c) {
			t.Fatal("legitimate SLH holder rejected")
		}
		if err := a.authorizeSignatureSubject("classic", key.Public(), x5c); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("explicit-composite-holder", func(t *testing.T) {
		issuer, err := composite.MLDSA44Ed25519.Name()
		if err != nil {
			t.Fatal(err)
		}
		if a.activeSLHHolder(issuer, x5c) {
			t.Fatal("composite issuer admitted without explicit subject policy")
		}
		x5c.SignaturePolicy = &provisioner.SignaturePolicy{AllowedProfiles: []string{profile.String()}}
		if a.activeSLHHolder(issuer, x5c) {
			t.Fatal("composite issuer admitted without the proof service")
		}
		a.config.AuthorityConfig.SLHProof = &authorityconfig.SLHProofOptions{Enabled: true}
		if !a.activeSLHHolder(issuer, x5c) {
			t.Fatal("active explicitly configured X5C holder rejected")
		}
		foreign := *x5c
		if a.activeSLHHolder(issuer, &foreign) || a.activeSLHHolder(issuer, (*provisioner.X5C)(nil)) {
			t.Fatal("inactive X5C instance admitted")
		}
	})
}
