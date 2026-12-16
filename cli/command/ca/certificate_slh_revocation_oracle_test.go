// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func assertSLHLeafRevoked(t *testing.T, issuerDER, revokedDER, validDER,
	crlDER []byte, serial *big.Int, options composite.ChainOptions,
) {
	t.Helper()
	if _, err := composite.VerifySLHChainWithoutRevocation(issuerDER,
		[][]byte{revokedDER}, options); err != nil {
		t.Fatalf("revoked certificate has an invalid path without CRL: %v", err)
	}
	if _, err := composite.VerifySLHChainWithLeafCRL(issuerDER,
		[][]byte{validDER}, crlDER, options); err != nil {
		t.Fatalf("unrevoked renewal rejected under fresh CRL: %v", err)
	}
	list, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatalf("parse fresh CRL: %v", err)
	}
	listed := false
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(serial) == 0 {
			listed = true
			break
		}
	}
	if !listed {
		t.Fatal("revoked certificate serial is absent from fresh CRL")
	}
	if _, err := composite.VerifySLHChainWithLeafCRL(issuerDER,
		[][]byte{revokedDER}, crlDER, options); err == nil {
		t.Fatal("revoked SLH certificate remained valid under fresh CRL")
	}
}
