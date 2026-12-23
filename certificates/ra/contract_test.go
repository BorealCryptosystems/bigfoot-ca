// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
)

// Independently encoded using big-endian uint32 field sizes, binary
// operation ID 00..1f, issuer 20..3f and previous fingerprint 40..5f.
func TestRARevocationVector(t *testing.T) {
	const id = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	scope := Scope{
		Authority:   "11111111-1111-4111-8111-111111111111",
		Owner:       "owner",
		Provisioner: "private-ra",
		Profile:     "classic",
		Issuer:      "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8",
	}
	request := Request{
		Action:   "REVOKE",
		Module:   "module",
		Serial:   "42",
		Previous: "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8",
		Passive:  true,
		Reason:   1,
	}
	for _, name := range []string{"", "ML-KEM-768", "id-MLDSA44-Ed25519-SHA512", "classic "} {
		invalid := scope
		invalid.Profile = name
		if _, err := invalid.Digest(id, request); err == nil {
			t.Fatal("unsupported RA scope")
		}
	}
	const expected = "Ifb8ucAsR3vUtvtqSNY_irFZsO475LHMcLhSRczuwQA"
	got, e := scope.Digest(id, request)
	if e != nil || got != expected {
		t.Fatalf("unexpected revocation digest %q", got)
	}
	for _, serial := range []string{"", "-1", "+1", "01", "0", " 42", "42.0", strings.Repeat("9", 48)} {
		bad := request
		bad.Serial = serial
		if _, e = scope.Digest(id, bad); e == nil {
			t.Errorf("accepted serial %q", serial)
		}
	}
	for _, reason := range []int{-1, 7, 8, 11} {
		bad := request
		bad.Reason = reason
		if _, e = scope.Digest(id, bad); e == nil {
			t.Errorf("accepted reason %d", reason)
		}
	}
	for _, mutate := range []func(*Scope, *Request){
		func(s *Scope, _ *Request) { s.Authority += "x" },
		func(s *Scope, _ *Request) { s.Owner += "x" },
		func(s *Scope, _ *Request) { s.Provisioner += "x" },
		// The sole admitted profile is checked separately above.
		func(s *Scope, _ *Request) { s.Issuer = id },
		func(_ *Scope, r *Request) { r.Module += "x" },
		func(_ *Scope, r *Request) { r.Reason = 5 },
		func(_ *Scope, r *Request) { r.Previous = id },
		func(_ *Scope, r *Request) { r.Serial = "41" },
	} {
		s, r := scope, request
		mutate(&s, &r)
		d, e := s.Digest(id, r)
		if e != nil || d == expected {
			t.Fatal("unbound public request field")
		}
	}
	for _, bad := range []string{id + "=", id[:42], id + "\n", strings.Repeat("A", 42) + "B"} {
		if _, e = scope.Digest(bad, request); e == nil {
			t.Fatal("noncanonical operation ID accepted")
		}
	}
}

func TestRAStrictPayload(t *testing.T) {
	for _, raw := range []string{
		`{"module":"a","m\u006fdule":"b"}`, `{"Module":"a"}`, `null`, `{"module":null}`,
		`{"cnf":{"x5rt#S256":"a","x5rt#S256":"b"}}`, `{"aud":[null]}`,
		`{"step":{"ra":{}}}`, `{"jti":"a"}{"jti":"a"}`, `{"exp":1.5}`,
	} {
		var claims authorization
		if rajson.Decode([]byte(raw), &claims) == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	raw, e := json.Marshal(header{Algorithm: "EdDSA", Key: "example", Type: "JWT"})
	var parsed header
	if e != nil || rajson.Decode(raw, &parsed) != nil || parsed.Type != "JWT" {
		t.Fatal("valid header refused")
	}
}
