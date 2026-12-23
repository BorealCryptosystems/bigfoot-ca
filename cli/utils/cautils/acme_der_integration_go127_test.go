//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// Compare both SDK entry points with the exact bytes already checked by the
// issuance flow. Open the existing account explicitly. Do not submit an order.
func checkACMEDERReaders(t *testing.T, directory, account, password, file, rootFile string, tlsRoot *x509.Certificate, expected []*x509.Certificate) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(tlsRoot)
	specialized, err := OpenKEMACMEAccount(directory, account, password, ca.WithRootFile(rootFile))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := readOrderReference(file)
	if err != nil {
		t.Fatal(err)
	}
	order, err := specialized.GetOrder(ref)
	if err != nil || order.CertificateURL == "" {
		t.Fatal("certificate URL unavailable")
	}
	generic, err := ca.NewGenericACMEClientWithContext(t.Context(), ca.GenericACMEClientConfig{
		DirectoryURL: directory, AccountKey: specialized.Key, RootCAs: roots,
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := generic.RecoverExistingACMEAccountContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if generic.AccountURL() != specialized.AccountURL() {
		t.Fatal("account selection differs")
	}
	check := func(chain [][]byte, err error) {
		t.Helper()
		if err != nil || len(chain) != len(expected) {
			t.Fatalf("DER chain length differs: %v", err)
		}
		for i, der := range chain {
			if !bytes.Equal(der, expected[i].Raw) {
				t.Fatalf("DER mismatch at position %d", i)
			}
		}
	}
	check(specialized.GetSignedCertificateChainContext(t.Context(), order.CertificateURL, composite.MaxTransportPEMBundleBytes))
	check(generic.GetGenericCertificateChainContext(t.Context(), order.CertificateURL))
	leaf, issuers, err := generic.GetGenericCertificateContext(t.Context(), order.CertificateURL)
	if err != nil || leaf == nil {
		t.Fatalf("metadata adapter unavailable: %v", err)
	}
	var adapted [][]byte
	for _, crt := range append([]*x509.Certificate{leaf}, issuers...) {
		adapted = append(adapted, crt.Raw)
	}
	check(adapted, nil)
}
