// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

// Exercise the revocation route against a genuine completed issuance and a
// corrupted durable binding. Removing the optional origin must not bypass
// verification of the CSR hash. Keep the unaltered legacy binding afterwards
// so the ordinary revocation assertions also cover that supported encoding.
func checkMTCRevocationStoredBinding(t *testing.T, ca *CA, client *ACMEClient, pair mtcRevocationPair) {
	t.Helper()
	ctx := context.Background()
	store := acme.MustDatabaseFromContext(ca.srv.BaseContext(nil))
	cert, err := store.GetCertificateBySerial(ctx, pair.standalone.SerialNumber.String())
	if err != nil {
		t.Fatal(err)
	}
	order, err := store.GetOrder(ctx, cert.OrderID)
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := ca.auth.GetDatabase().(nosql.DB)
	if !ok {
		t.Fatal("authority does not expose its nosql store")
	}
	table, key := []byte("acme_order_state_v3"), []byte(order.ID)
	original, err := raw.Get(table, key)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(value any) []byte {
		t.Helper()
		result, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	before := encode(order.MTC)
	if bytes.Count(original, before) != 1 {
		t.Fatal("binding is not unique in the canonical state")
	}
	legacy := *order.MTC
	legacy.Origin = ""
	corrupt := legacy
	corrupt.CSRHash[0] ^= 1
	if err := raw.Set(table, key, bytes.Replace(original, before, encode(corrupt), 1)); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := raw.Set(table, key, bytes.Replace(original, before, encode(legacy), 1)); err != nil {
			t.Error(err)
		}
	}()
	// Read back through the real adapter: the fixture is structurally valid,
	// so a rejection must come from the issuance binding check, not the codec.
	loaded, err := store.GetOrder(ctx, order.ID)
	if err != nil || loaded.MTC == nil || *loaded.MTC != corrupt {
		t.Fatalf("corrupted fixture was not readable: %v", err)
	}
	err = client.RevokeMTCCertificate(pair.relative.Raw, nil)
	var problem *acme.Error
	if !errors.As(err, &problem) || problem.Type != "urn:ietf:params:acme:error:malformed" {
		t.Fatalf("altered issuance binding was not refused: %v", err)
	}
	revoked, err := ca.auth.GetDatabase().IsRevoked(pair.standalone.SerialNumber.String())
	if err != nil || revoked {
		t.Fatalf("refused revocation changed durable status: %v %v", revoked, err)
	}
}
