//go:build go1.27

package acme

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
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

// A legacy store cannot publish a composite certificate through the V3
// reservation protocol. The positive path uses a real authority and bbolt V3
// store in db/nosql/TestFinalizeCompositeV3WithRealAuthorityAndStore.
func TestOrderFinalizeCompositeRejectsStoreWithoutV3(t *testing.T) {
	order := &Order{
		ID: "order-id", AccountID: "account-id", Status: StatusReady,
		ExpiresAt:   time.Now().Add(time.Hour),
		Identifiers: []Identifier{{Type: DNS, Value: "localhost"}},
	}
	store := &MockDB{
		MockGetAccount: func(_ context.Context, id string) (*Account, error) {
			if id != order.AccountID {
				t.Fatalf("account lookup ID = %q, want %q", id, order.AccountID)
			}
			return &Account{ID: id, ProvisionerID: order.ProvisionerID, Status: StatusValid}, nil
		},
		MockCreateCertificate: func(context.Context, *Certificate) error {
			t.Fatal("legacy store published a composite certificate")
			return nil
		},
	}
	provider := &MockProvisioner{
		MauthorizeSign: func(context.Context, string) ([]provisioner.SignOption, error) { return nil, nil },
		MgetOptions:    func() *provisioner.Options { return nil },
	}
	authority := &compositeSigningStub{
		mockSignAuth: &mockSignAuth{areSANsAllowed: func(context.Context, []string) error { return nil }},
		sign: func() ([]casapi.X509Certificate, error) {
			t.Fatal("legacy composite signer was called without V3 reservation")
			return nil, nil
		},
	}
	csr := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
	}
	err := order.FinalizeComposite(context.Background(), store, csr,
		casapi.X509Request{}, authority, provider)
	if err == nil || !strings.Contains(err.Error(), "ACME order v3 finalization is unavailable") {
		t.Fatalf("legacy store finalization error = %v", err)
	}
	if order.Status != StatusReady || order.CertificateID != "" {
		t.Fatalf("legacy store changed order: status=%s certificate=%q", order.Status, order.CertificateID)
	}
}
