// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

func TestMTCLifecycleReplacementID(t *testing.T) {
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	parent := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true,
		BasicConstraintsValid: true, SubjectKeyId: []byte{1, 2, 3},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(42), DNSNames: []string{"example.test"},
		AuthorityKeyId: []byte{1, 2, 3},
		NotBefore:      now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent,
		leafPublic, signer)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := &mtcIssueLifecycle{previousDER: der}
	selected := &acmeAPI.Directory{RenewalInfo: "https://ca.example/renewal-info"}
	id, err := mtcLifecycleReplacementID(selected, lifecycle)
	if err != nil || id != "AQID.Kg" {
		t.Fatalf("ARI identity = %q, %v", id, err)
	}
	// An expired predecessor still names the replacement order. Only the
	// advisory ARI GET is skipped by the manual command after expiry.
	expired := *leaf
	expired.NotBefore = now.Add(-3 * time.Hour)
	expired.NotAfter = now.Add(-2 * time.Hour)
	expiredDER, err := x509.CreateCertificate(rand.Reader, &expired, parent,
		leafPublic, signer)
	if err != nil {
		t.Fatal(err)
	}
	gotExpired, err := mtcLifecycleReplacementID(selected,
		&mtcIssueLifecycle{previousDER: expiredDER})
	if err != nil || gotExpired != id {
		t.Fatalf("expired predecessor replacement = %q, %v", gotExpired, err)
	}
	request := acmeAPI.NewOrderRequest{Replaces: &id}
	encoded, err := json.Marshal(request)
	if err != nil || !strings.Contains(string(encoded), `"replaces":"AQID.Kg"`) {
		t.Fatalf("replacement not serialized: %s, %v", encoded, err)
	}
	if id, err = mtcLifecycleReplacementID(&acmeAPI.Directory{}, lifecycle); err != nil || id != "" {
		t.Fatalf("unannounced ARI used: %q, %v", id, err)
	}
	if id, err = mtcLifecycleReplacementID(selected, nil); err != nil || id != "" {
		t.Fatalf("initial issuance used ARI: %q, %v", id, err)
	}
	if _, err := mtcLifecycleReplacementID(nil, lifecycle); err == nil {
		t.Fatal("missing directory accepted")
	}
	if _, err := mtcLifecycleReplacementID(selected,
		&mtcIssueLifecycle{previousDER: []byte("malformed")}); err == nil {
		t.Fatal("invalid previous certificate accepted")
	}
}

func TestVerifyMTCOrderReplacement(t *testing.T) {
	for _, tc := range []struct {
		name     string
		order    *acme.Order
		expected string
		wantErr  bool
	}{
		{name: "matching pending", order: &acme.Order{Status: acme.StatusPending, Replaces: "AQID.Kg"}, expected: "AQID.Kg"},
		{name: "matching ready", order: &acme.Order{Status: acme.StatusReady, Replaces: "AQID.Kg"}, expected: "AQID.Kg"},
		{name: "matching processing", order: &acme.Order{Status: acme.StatusProcessing, Replaces: "AQID.Kg"}, expected: "AQID.Kg"},
		{name: "matching valid", order: &acme.Order{Status: acme.StatusValid, Replaces: "AQID.Kg"}, expected: "AQID.Kg"},
		{name: "legacy", order: &acme.Order{}, expected: ""},
		{name: "missing pending", order: &acme.Order{Status: acme.StatusPending}, expected: "AQID.Kg", wantErr: true},
		{name: "missing ready", order: &acme.Order{Status: acme.StatusReady}, expected: "AQID.Kg", wantErr: true},
		{name: "different processing", order: &acme.Order{Status: acme.StatusProcessing, Replaces: "AQID.Kw"}, expected: "AQID.Kg", wantErr: true},
		{name: "different valid", order: &acme.Order{Status: acme.StatusValid, Replaces: "AQID.Kw"}, expected: "AQID.Kg", wantErr: true},
		{name: "unexpected", order: &acme.Order{Replaces: "AQID.Kg"}, expected: "", wantErr: true},
		{name: "nil", expected: "", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyMTCOrderReplacement(tc.order, tc.expected)
			if (err != nil) != tc.wantErr {
				t.Fatalf("verification error = %v, wantErr %t", err, tc.wantErr)
			}
		})
	}
}
