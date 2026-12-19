// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

type uncertainFinalizationDB struct {
	*MockDB
	order  *Order
	marked bool
}

func (*uncertainFinalizationDB) SQLSharedFinalization() bool { return true }

func (db *uncertainFinalizationDB) ReserveClassicFinalization(_ context.Context,
	_, _ string, _ [32]byte,
) (*Order, bool, error) {
	if db.marked {
		return nil, false, NewError(ErrorOrderNotReadyType,
			"operator reconciliation is required")
	}
	db.order.Status = StatusProcessing
	return db.order, true, nil
}

func (db *uncertainFinalizationDB) CheckClassicFinalization(context.Context,
	string, string, [32]byte,
) error {
	if db.marked {
		return ErrClassicFinalizationUncertain
	}
	return nil
}

func (db *uncertainFinalizationDB) MarkClassicFinalizationUncertain(
	_ context.Context, _, _ string, _ [32]byte,
) error {
	db.marked = true
	return nil
}

func (*uncertainFinalizationDB) CompleteClassicFinalization(context.Context,
	string, string, [32]byte, *Certificate,
) (*Order, error) {
	panic("failed signer cannot complete finalization")
}

func TestClassicSignerErrorMarksOutcomeAndRejectsRetry(t *testing.T) {
	order := &Order{
		ID: "order", AccountID: "account", Status: StatusReady,
		ExpiresAt:        time.Now().Add(time.Hour),
		AuthorizationIDs: []string{"authz"},
		Identifiers:      []Identifier{{Type: DNS, Value: "example.test"}},
	}
	store := &uncertainFinalizationDB{
		MockDB: &MockDB{MockGetAuthorization: func(context.Context,
			string,
		) (*Authorization, error) {
			return &Authorization{Status: StatusValid}, nil
		}},
		order: order,
	}
	request := &x509.CertificateRequest{
		Raw:      []byte("csr"),
		Subject:  pkix.Name{CommonName: "example.test"},
		DNSNames: []string{"example.test"},
	}
	prov := &MockProvisioner{
		MauthorizeSign: func(context.Context, string) ([]provisioner.SignOption, error) {
			return nil, nil
		},
		MgetOptions: func() *provisioner.Options { return nil },
	}
	signer := &mockSignAuth{signWithContext: func(context.Context,
		*x509.CertificateRequest, provisioner.SignOptions,
		...provisioner.SignOption,
	) ([]*x509.Certificate, error) {
		return nil, errors.New("signer failed")
	}}
	if err := order.Finalize(context.Background(), store, request,
		signer, prov); err == nil || !store.marked ||
		order.Status != StatusProcessing {
		t.Fatalf("signer error lost uncertainty: marked=%v status=%s err=%v",
			store.marked, order.Status, err)
	}
	if err := order.Finalize(context.Background(), store, request,
		signer, prov); err == nil {
		t.Fatal("uncertain signing outcome accepted a second finalization")
	}
}
