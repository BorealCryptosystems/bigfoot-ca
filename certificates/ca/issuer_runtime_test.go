// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

type issuerListenerFixture struct {
	listLifetime          time.Duration
	revocationSubjects    []decision.Algorithm
	population            string
	guard                 *registry.Guard
	closeTransition       func()
	service               *IssuerService
	store                 *registry.Store
	ref                   registry.Digest
	issuer                []byte
	url                   string
	assignment            registry.Assignment
	source                issuers.Source
	config                registry.Config
	home                  string
	keyFile, passwordFile string
	tokenKey              *IssuerTokenKey
	localTokenPin         registry.Digest
	tokenManager          *IssuerTokenManager
	closeProvider         func()
}

func activateIssuerListener(t *testing.T, cfg *config.Config, acmeProvisioner string) issuerListenerFixture {
	t.Helper()
	return activateIssuerListenerProfile(t, cfg, acmeProvisioner, "ECDSA")
}

func activateIssuerListenerProfile(t *testing.T, cfg *config.Config, acmeProvisioner, profile string) issuerListenerFixture {
	return activateIssuerListenerSource(t, cfg, acmeProvisioner, profile, false)
}

func activateIssuerListenerSource(t *testing.T, cfg *config.Config, acmeProvisioner, profile string, software bool) issuerListenerFixture {
	mode := "local"
	if software {
		mode = "softkms"
	}
	return activateIssuerListenerProvider(t, cfg, acmeProvisioner, profile, mode)
}

func activateIssuerListenerProvider(t *testing.T, cfg *config.Config, acmeProvisioner, profile, mode string) issuerListenerFixture {
	t.Helper()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.NotEmpty(t, cfg.InsecureAddress)
	rawURL := "http://" + cfg.InsecureAddress + "/crl/first"
	dir := t.TempDir()
	var key crypto.Signer
	var err error
	portable := mode == "pkcs11-portable"
	if portable {
		mode = "pkcs11"
	}
	var localTokenPin registry.Digest
	var tokenSource issuers.Source
	var tokenKey *IssuerTokenKey
	var tokenManager *IssuerTokenManager
	var closeProvider func()
	if mode == "pkcs11" {
		require.Equal(t, "ECDSA", profile)
		key, tokenSource, tokenKey, tokenManager, closeProvider = issuerTokenTestKey(t)
	} else {
		switch profile {
		case "ECDSA":
			key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		case "ML-DSA-65":
			key, err = mldsa.GenerateKey(mldsa.MLDSA65())
		default:
			t.Fatal("unsupported issuer fixture profile")
		}
	}
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "List owner"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	_, alg, err := decision.ParseSingleSigner(cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	local := filepath.Join(dir, "signer.pem")
	pass := []byte(rand.Text())
	t.Cleanup(func() { clear(pass) })
	if mode != "pkcs11" {
		_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(pass), pemutil.ToFile(local, 0600))
		require.NoError(t, err)
	}
	source := issuers.Local(alg, local, pass)
	passwordFile := filepath.Join(dir, "password")
	require.NoError(t, os.WriteFile(passwordFile, pass, 0600))
	if mode == "softkms" {
		manager, err := softkms.New(t.Context(), apiv1.Options{Type: apiv1.SoftKMS})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, manager.Close()) })
		source = issuers.Software(alg, manager, local, pass)
	}
	if mode == "pkcs11" {
		source = tokenSource
		if portable {
			localTokenPin = source.Reference()
			source, err = source.BindIssuer(localTokenPin, cert.RawSubjectPublicKeyInfo)
			require.NoError(t, err)
		}
	}
	home := filepath.Join(dir, "registry")
	site, err := registry.Begin(home, registry.Bolt, source.Reference(), sha256.Sum256(raw))
	require.NoError(t, err)
	csr, err := source.CreateCSR(cert.RawSubject, cert.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	storeConfig, err := registry.Resume(home, site, csr, source.CheckPossession)
	require.NoError(t, err)
	s, err := registry.Open(home, storeConfig)
	require.NoError(t, err)
	t.Cleanup(func() {
		// Restart tests close the original store before opening a new owner.
		if err := s.Close(); err != nil && !errors.Is(err, registry.ErrClosed) {
			t.Error(err)
		}
	})
	pin := sha256.Sum256(raw)
	require.NoError(t, s.PinAnchor(raw, pin, time.Now()))
	path, err := s.RegisterPath(uuid.New(), source.Reference(), pin, nil, time.Now())
	require.NoError(t, err)
	ref, err := s.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: rawURL})
	require.NoError(t, err)
	guard, err := registry.NewGuard([]*registry.Store{s}, 300*time.Second, 32)
	require.NoError(t, err)
	service, err := NewIssuerService(cfg, s, guard, time.Hour)
	require.NoError(t, err)
	r := service.Runtime()
	t.Cleanup(func() { require.NoError(t, r.Close()) })

	h, err := issuers.Open(s, path, source, time.Now())
	require.NoError(t, err)
	roles := []identity.PublicKey{}
	cat, err := issuers.NewCatalog([]*issuers.Handle{h}, roles, 16)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cat.Close()) })
	head, err := s.CurrentRevision()
	require.NoError(t, err)
	row := decision.Policy{Scope: decision.Scope{Generation: path.Generation, Protocol: decision.Publisher, Provisioner: "crl", Population: "all", Signer: alg},
		Issuer: decision.Rights{PublishCRL: decision.Allow}, CRLSigning: decision.Permitted}
	rules := authority.IssuerPolicies{Publication: []authority.ListPolicy{{Scope: ref, Policy: row}}, LifetimeSeconds: 3600}
	policy, err := rules.Digest(now)
	require.NoError(t, err)
	v := registry.IssuerSpec{Path: path, Profile: alg, KeyRef: source.Reference(), State: decision.Active, CRLScope: ref}
	q := registry.Proposal{Expected: head.Number, Authority: s.AuthorityID(), Epoch: s.Epoch(), Policy: policy,
		Approval: sha256.Sum256([]byte(uuid.NewString())), Participants: []uuid.UUID{site.Domain}, Spec: registry.RevisionSpec{Issuers: []registry.IssuerSpec{v}}}
	if acmeProvisioner != "" {
		q.Spec.Bindings = []registry.IssuerBinding{{
			Protocol: registry.ACME, Provisioner: acmeProvisioner, Fixed: path.Generation,
		}}
		for _, prov := range cfg.AuthorityConfig.Provisioners {
			if prov.GetID() == "acme/legacy" {
				q.Spec.Bindings = append(q.Spec.Bindings, registry.IssuerBinding{Protocol: registry.ACME, Provisioner: prov.GetID(), Fixed: path.Generation})
			}
		}
	}
	candidate, err := s.PrepareRevision(q, time.Now())
	require.NoError(t, err)
	c := authority.IssuerCandidate{Keys: cat, Policies: rules, Activation: registry.Activation{Candidate: candidate,
		Expected: head, Epoch: q.Epoch, Authority: q.Authority, Policy: policy, Approval: q.Approval, OtherRoles: roles}}
	p := authority.RevisionPermit{Action: authority.PublishCandidate, Approval: q.Approval, Candidate: candidate, Expected: head, Epoch: q.Epoch}
	// The exact same prepared proposal must fail before any reservation
	// when the attached listener no longer owns its HTTP location.
	wrong := *cfg
	wrong.InsecureAddress = ""
	unbound, err := NewIssuerService(&wrong, s, guard, time.Hour)
	require.NoError(t, err)
	require.ErrorIs(t, unbound.Runtime().Prepublish(t.Context(), p, c, ref), registry.ErrConflict)
	p.Action = authority.ChangeRevision
	_, err = unbound.Runtime().Activate(t.Context(), p, c)
	require.ErrorIs(t, err, registry.ErrConflict)
	initial, err := s.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, head, initial)
	unpublished, err := s.CRLStatus(ref)
	require.NoError(t, err)
	require.Empty(t, unpublished.Reserved)
	require.NoError(t, unbound.Runtime().Close())
	p.Action = authority.PublishCandidate
	require.NoError(t, r.Prepublish(t.Context(), p, c, ref))
	p.Action = authority.ChangeRevision
	active, err := r.Activate(t.Context(), p, c)
	require.NoError(t, err)
	return issuerListenerFixture{
		guard:   guard,
		service: service, store: s, ref: ref, issuer: raw, url: rawURL,
		source: source, config: storeConfig, home: home, keyFile: local, passwordFile: passwordFile, tokenKey: tokenKey, localTokenPin: localTokenPin, tokenManager: tokenManager, closeProvider: closeProvider,
		assignment: registry.Assignment{
			Authority: q.Authority, Epoch: q.Epoch, Revision: active.Revision,
			Path: path, Policy: policy,
		},
	}
}

func TestIssuerRuntimeListener(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	listener := budgetListener(t)
	cfg.InsecureAddress = listener.Addr().String()
	f := activateIssuerListener(t, cfg, "")
	service, s, ref, raw, rawURL := f.service, f.store, f.ref, f.issuer, f.url
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(service))
	require.NoError(t, err)
	require.NotNil(t, instance.insecureSrv)
	serveBudgetListener(t, instance, instance.insecureSrv, listener)
	client := &http.Client{Timeout: 300 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	resp, err := client.Get(rawURL)
	require.NoError(t, err)
	der, err := io.ReadAll(io.LimitReader(resp.Body, composite.MaxCompositeCRLDERBytes+1))
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)
	_, err = composite.VerifyIssuerCRL(raw, der, rawURL, time.Now())
	require.NoError(t, err)
	require.Error(t, instance.Reload())
	require.ErrorIs(t, instance.auth.RemoveProvisioner(t.Context(), "legacy"), authority.ErrRevisionRequired)
	require.ErrorIs(t, instance.auth.RemoveAdmin(t.Context(), "legacy"), authority.ErrRevisionRequired)
	require.ErrorIs(t, instance.auth.RemoveAuthorityPolicy(t.Context()), authority.ErrRevisionRequired)
	require.NoError(t, instance.auth.GenerateCertificateRevocationList())
	current, err := s.CRLStatus(ref)
	require.NoError(t, err)
	require.Equal(t, "2", current.Published.Number)
	for _, wrong := range []string{"https://" + cfg.InsecureAddress + "/crl/first", "http://foreign.test/crl", "http://127.0.0.1:1/crl"} {
		_, err = service.bind(instance.auth.ScopedLists(), []string{wrong})
		require.Error(t, err)
	}
}
