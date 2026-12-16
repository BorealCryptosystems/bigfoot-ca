//go:build go1.27

package acme

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type compositeSigningStub struct {
	*mockSignAuth
	sign func() ([]casapi.X509Certificate, error)
}

func (s *compositeSigningStub) CompositeX509Profile() (string, bool) {
	return "id-MLDSA44-Ed25519-SHA512", true
}

func (s *compositeSigningStub) SignCompositeWithContext(
	_ context.Context, _ casapi.X509Request, _ provisioner.SignOptions,
	_ ...provisioner.SignOption,
) ([]casapi.X509Certificate, error) {
	return s.sign()
}

func TestOrderFinalizeCompositeTypedChainAndFailures(t *testing.T) {
	profile := composite.MLDSA44Ed25519
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	key, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "composite test issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	der, err := composite.CreateCertificate(template, nil, public, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := casapi.ParseCompositeCertificate(der, profile, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name        string
		chain       []casapi.X509Certificate
		signError   error
		wantError   string
		wantPersist bool
	}{
		{name: "empty chain", wantError: "empty composite certificate chain"},
		{name: "invalid DER", chain: []casapi.X509Certificate{{}}, wantError: "invalid composite certificate"},
		{name: "signing error", signError: errors.New("signing failed"), wantError: "error signing certificate"},
		{name: "success", chain: []casapi.X509Certificate{valid}, wantPersist: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			order := &Order{
				ID:          "order-id",
				AccountID:   "account-id",
				Status:      StatusReady,
				ExpiresAt:   now.Add(time.Hour),
				Identifiers: []Identifier{{Type: DNS, Value: "localhost"}},
			}
			csr := &x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "localhost"},
				DNSNames: []string{"localhost"},
			}
			persisted := false
			store := &MockDB{
				MockCreateCertificate: func(_ context.Context, cert *Certificate) error {
					persisted = true
					if cert.AccountID != order.AccountID || cert.OrderID != order.ID ||
						cert.Leaf == nil || string(cert.Leaf.Raw) != string(der) {
						t.Fatal("composite DER or order linkage was not preserved")
					}
					cert.ID = "certificate-id"
					return nil
				},
				MockUpdateOrder: func(_ context.Context, updated *Order) error {
					if updated.Status != StatusValid || updated.CertificateID != "certificate-id" {
						t.Fatal("successful finalize did not make the order valid")
					}
					return nil
				},
			}
			provider := &MockProvisioner{
				MauthorizeSign: func(context.Context, string) ([]provisioner.SignOption, error) {
					return nil, nil
				},
				MgetOptions: func() *provisioner.Options { return nil },
			}
			authority := &compositeSigningStub{
				mockSignAuth: &mockSignAuth{areSANsAllowed: func(context.Context, []string) error { return nil }},
				sign: func() ([]casapi.X509Certificate, error) {
					return scenario.chain, scenario.signError
				},
			}
			err := order.FinalizeComposite(context.Background(), store, csr, casapi.X509Request{}, authority, provider)
			if scenario.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), scenario.wantError) {
					t.Fatalf("finalize error = %v, want %q", err, scenario.wantError)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if persisted != scenario.wantPersist {
				t.Fatalf("certificate persisted=%t, want %t", persisted, scenario.wantPersist)
			}
		})
	}
}
