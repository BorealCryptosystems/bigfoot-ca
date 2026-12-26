//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/smallstep/nosql"
)

func TestFinalizeV3IdentifierProfilesWithRealAuthorityAndStore(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		identifiers []acme.Identifier
		commonName  string
		dnsNames    []string
		ipNames     []string
		permanent   string
		wantError   string
	}{
		{
			name:        "permanent-identifier",
			identifiers: []acme.Identifier{{Type: acme.PermanentIdentifier, Value: "device-123"}},
			commonName:  "device-123", permanent: "device-123",
		},
		{
			name: "dns-and-permanent-identifier",
			identifiers: []acme.Identifier{
				{Type: acme.DNS, Value: "example.test"},
				{Type: acme.PermanentIdentifier, Value: "device-123"},
			},
			commonName: "device-123", dnsNames: []string{"example.test"}, permanent: "device-123",
			wantError: "invalid ACME permanent identifier order",
		},
		{
			name: "ip-only",
			identifiers: []acme.Identifier{
				{Type: acme.IP, Value: "192.0.2.10"},
				{Type: acme.IP, Value: "192.0.2.11"},
			},
			ipNames: []string{"192.0.2.10", "192.0.2.11"},
		},
		{
			name: "dns-and-ip",
			identifiers: []acme.Identifier{
				{Type: acme.DNS, Value: "example.test"},
				{Type: acme.IP, Value: "192.0.2.10"},
			},
			commonName: "example.test", dnsNames: []string{"example.test"},
			ipNames: []string{"192.0.2.10"},
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ca, provider := newClassicOrderAuthority(t)
			ctx := t.Context()
			store, err := newMigratedACMEStore(t, ca.GetDatabase().(*db.DB).DB)
			if err != nil {
				t.Fatal(err)
			}
			accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			account := &acme.Account{
				Key:           &jose.JSONWebKey{Key: &accountKey.PublicKey},
				ProvisionerID: provider.GetID(), Status: acme.StatusValid,
			}
			if err := store.CreateAccount(ctx, account); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			var authorizationIDs []string
			for _, identifier := range scenario.identifiers {
				authorization := &acme.Authorization{
					AccountID: account.ID, Status: acme.StatusValid,
					Identifier: identifier, ExpiresAt: now.Add(time.Hour),
				}
				if err := store.CreateAuthorization(ctx, authorization); err != nil {
					t.Fatal(err)
				}
				authorizationIDs = append(authorizationIDs, authorization.ID)
			}
			const orderID = "identifier-v3-order"
			putIndexedOrder(t, store, &dbOrder{
				ID: orderID, AccountID: account.ID, ProvisionerID: provider.GetID(),
				Identifiers: scenario.identifiers, AuthorizationIDs: authorizationIDs,
				CreatedAt: now, ExpiresAt: now.Add(time.Hour), Status: acme.StatusReady,
			})
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			requestTemplate := &x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: scenario.commonName},
				DNSNames: scenario.dnsNames,
			}
			for _, address := range scenario.ipNames {
				requestTemplate.IPAddresses = append(requestTemplate.IPAddresses, net.ParseIP(address))
			}
			csrDER, err := x509.CreateCertificateRequest(rand.Reader, requestTemplate, key)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatal(err)
			}
			if err := csr.CheckSignature(); err != nil {
				t.Fatalf("signed request invalid: %v", err)
			}
			order, err := store.GetOrder(ctx, orderID)
			if err != nil {
				t.Fatal(err)
			}
			err = order.Finalize(ctx, store, csr, ca, provider)
			if scenario.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), scenario.wantError) {
					t.Fatalf("finalization error = %v, want %q", err, scenario.wantError)
				}
				refused, err := store.GetOrder(ctx, orderID)
				if err != nil || refused == nil || refused.Status == acme.StatusValid || refused.CertificateID != "" {
					t.Fatalf("refused order published: order=%+v error=%v", refused, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			completed, err := store.GetOrder(ctx, orderID)
			if err != nil || completed == nil || completed.Status != acme.StatusValid || completed.CertificateID == "" {
				t.Fatalf("order not published: order=%+v error=%v", completed, err)
			}
			certificate, err := store.GetCertificate(ctx, completed.CertificateID)
			if err != nil || certificate == nil || certificate.Leaf == nil || certificate.AccountID != account.ID ||
				certificate.OrderID != orderID || len(certificate.Intermediates) == 0 {
				t.Fatalf("certificate linkage invalid: certificate=%+v error=%v", certificate, err)
			}
			leaf := certificate.Leaf
			if err := leaf.CheckSignatureFrom(certificate.Intermediates[0]); err != nil {
				t.Fatalf("issued signature invalid: %v", err)
			}
			if leaf.Subject.CommonName != scenario.commonName {
				t.Fatalf("common name = %q, want %q", leaf.Subject.CommonName, scenario.commonName)
			}
			if scenario.permanent != "" {
				sans, err := x509util.ParseSubjectAlternativeNames(leaf)
				if err != nil || len(sans.PermanentIdentifiers) != 1 ||
					sans.PermanentIdentifiers[0].Identifier != scenario.permanent {
					t.Fatalf("permanent identifier missing or changed: %+v, %v", sans, err)
				}
			} else {
				if len(leaf.DNSNames) != len(scenario.dnsNames) ||
					len(leaf.IPAddresses) != len(scenario.ipNames) {
					t.Fatalf("SAN counts changed: DNS=%v IP=%v", leaf.DNSNames, leaf.IPAddresses)
				}
				for i, name := range scenario.dnsNames {
					if leaf.DNSNames[i] != name {
						t.Fatalf("DNS SAN = %v", leaf.DNSNames)
					}
				}
				for i, address := range scenario.ipNames {
					if !leaf.IPAddresses[i].Equal(net.ParseIP(address)) {
						t.Fatalf("IP SAN = %v", leaf.IPAddresses)
					}
				}
			}
		})
	}
}

func newClassicOrderAuthority(t *testing.T) (*authority.Authority, *provisioner.ACME) {
	t.Helper()
	return newClassicOrderAuthorityForEngine(t, nosql.BBoltDriver)
}

func newClassicOrderAuthorityForEngine(t *testing.T, engine string, extra ...authority.Option) (*authority.Authority, *provisioner.ACME) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test issuer"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writePEM := func(name, kind string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	issuer := writePEM("issuer.crt", "CERTIFICATE", der)
	provider := &provisioner.ACME{Name: "test", Type: "ACME"}
	options := []authority.Option{authority.WithConfig(&config.Config{
		SkipValidation:   true,
		DB:               &db.Config{Type: engine, DataSource: filepath.Join(dir, "ca.db")},
		CommonName:       "localhost",
		DNSNames:         []string{"localhost"},
		Root:             []string{issuer},
		IntermediateCert: issuer,
		IntermediateKey:  writePEM("issuer.key", "PRIVATE KEY", keyDER),
		AuthorityConfig: &config.AuthConfig{
			X509Profile:  "classic",
			Provisioners: provisioner.List{provider},
		},
	})}
	ca, err := authority.NewEmbedded(append(options, extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ca.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	return ca, provider
}
