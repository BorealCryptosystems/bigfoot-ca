// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// A shared SQL store cannot use a CA instance's local clock for ACME expiry
// decisions. This fixture intentionally omits the SQL decision clock.
type sqlStoreWithoutDecisionClock struct {
	*MockDB
}

func (*sqlStoreWithoutDecisionClock) SQLSharedFinalization() bool { return true }

func (*sqlStoreWithoutDecisionClock) CheckClassicFinalization(
	context.Context, string, string, [32]byte,
) error {
	return nil
}

func TestSQLFinalizationWithoutDecisionClockFailsClosed(t *testing.T) {
	order := &Order{
		ID: "order", AccountID: "account", Status: StatusReady,
		ExpiresAt: time.Now().Add(time.Hour),
	}
	store := &sqlStoreWithoutDecisionClock{MockDB: &MockDB{}}
	request := &x509.CertificateRequest{Raw: []byte("csr")}
	signerCalls := 0
	signer := &mockSignAuth{signWithContext: func(
		context.Context, *x509.CertificateRequest, provisioner.SignOptions,
		...provisioner.SignOption,
	) ([]*x509.Certificate, error) {
		signerCalls++
		return nil, nil
	}}

	for range 2 {
		err := order.Finalize(context.Background(), store, request,
			signer, &MockProvisioner{})
		if err == nil || !strings.Contains(err.Error(),
			"ACME SQL decision clock is unavailable") {
			t.Fatalf("missing SQL clock did not fail closed: %v", err)
		}
		if order.Status != StatusReady || signerCalls != 0 {
			t.Fatalf("missing SQL clock changed order or reached signer: status=%s calls=%d",
				order.Status, signerCalls)
		}
	}
}
