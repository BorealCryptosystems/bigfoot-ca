//go:build !nopgx || !nomysql

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql"
)

// Prepare the exact classic role record normally written by CA initialization.
// The target here is the Authority SDK and its HTTP routes on existing stores;
// this fixture does not qualify the separate CLI/schema initialization flow.
func prepareSLHSharedCRLRole(t *testing.T, driver, source, authorityID string) {
	t.Helper()
	store, err := nosql.New(driver, source)
	if err != nil {
		t.Fatal("cannot open shared role fixture")
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error("cannot close shared role fixture")
		}
	}()
	role := struct {
		Version int    `json:"version"`
		Role    string `json:"role"`
		CAID    []byte `json:"caId"`
	}{Version: 3, Role: "classic", CAID: []byte(authorityID)}
	wire, err := json.Marshal(role)
	if err != nil {
		t.Fatal(err)
	}
	table := []byte("bigfoot_authority_role_v1")
	if err := store.CreateTable(table); err != nil {
		t.Fatal("cannot prepare shared role table")
	}
	if _, swapped, err := store.CmpAndSwap(table, []byte("authority"), nil, wire); err != nil || !swapped {
		t.Fatalf("shared role fixture was not empty: %v", err)
	}
}

func testSLHSharedRevocation(t *testing.T, first, second slhSharedHTTPAuthority,
	client *http.Client, leaf *x509.Certificate, issuerDER []byte,
) {
	t.Helper()
	before, err := second.a.GetCertificateRevocationList()
	if err != nil {
		t.Fatal(err)
	}
	ctx := provisioner.NewContextWithMethod(t.Context(), provisioner.RevokeMethod)
	opts := &authority.RevokeOptions{
		Serial: leaf.SerialNumber.String(), Crt: leaf,
		ACME: true, PassiveOnly: true, ReasonCode: 1,
	}
	// This is the internal authority entry used after ACME authorization.
	// HTTP revocation authorization remains a distinct existing qualification.
	if err := first.a.Revoke(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if revoked, err := second.a.IsRevoked(opts.Serial); err != nil || !revoked {
		t.Fatalf("second authority did not observe revocation: %v %v", revoked, err)
	}
	after, err := second.a.GetCertificateRevocationList()
	if err != nil || after == nil || after.Number <= before.Number {
		t.Fatalf("shared CRL did not advance: %v", err)
	}
	response, err := client.Get(second.server.URL + "/crl")
	if err != nil {
		t.Fatal(err)
	}
	der, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	closeErr := response.Body.Close()
	if response.StatusCode != http.StatusOK || readErr != nil || closeErr != nil || !bytes.Equal(der, after.Data) {
		t.Fatalf("second authority did not publish exact CRL: status=%d read=%v close=%v", response.StatusCode, readErr, closeErr)
	}
	crl, err := composite.VerifyIssuerCRL(issuerDER, der, "https://ca.example.invalid/crl", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 && entry.ReasonCode == 1 {
			found = true
		}
	}
	if !found {
		t.Fatal("signed CRL omitted the revoked serial or its reason")
	}
	if err := second.a.Revoke(ctx, opts); err == nil {
		t.Fatal("duplicate revocation was accepted on the second instance")
	}
	unchanged, err := first.a.GetCertificateRevocationList()
	if err != nil || unchanged == nil || !bytes.Equal(unchanged.Data, der) || unchanged.Number != after.Number {
		t.Fatalf("refused repeat changed the durable CRL: %v", err)
	}
}
