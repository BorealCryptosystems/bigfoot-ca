// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import "testing"

func TestPoPOrderPayloadReplacementField(t *testing.T) {
	const prefix = `{"identifiers":[{"type":"ip","value":"127.0.0.1"},` +
		`{"type":"pop","value":""}],"popKey":"AA"`
	for _, tc := range []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "initial", body: prefix + `}`},
		{name: "replacement", body: prefix + `,"replaces":"AQ.AQ"}`},
		{name: "null", body: prefix + `,"replaces":null}`, wantErr: true},
		{name: "empty", body: prefix + `,"replaces":""}`, wantErr: true},
		{name: "invalid", body: prefix + `,"replaces":"bad"}`, wantErr: true},
		{name: "duplicate", body: prefix + `,"replaces":"AQ.AQ","replaces":"AQ.AQ"}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validatePoPOrderPayload([]byte(tc.body))
			if (err != nil) != tc.wantErr {
				t.Fatalf("validatePoPOrderPayload() = %v, wantErr %t", err, tc.wantErr)
			}
		})
	}
}

func TestPoPRejectMarkersOnCSROrders(t *testing.T) {
	for _, raw := range []string{`{"csr":"AQ","pop":true}`, `{"csr":"AQ","popKey":"AQ"}`, `{"csr":"AQ","kemEnrollment":"rfc9883"}`, `{"csr":"AQ","kemMethod":"cmp"}`, `{"csr":"AQ","csr":"Ag"}`, `{"csr":"AQ","CSR":"Ag"}`} {
		if err := parseCSRFinalizePayload([]byte(raw), &FinalizeRequest{}); err == nil {
			t.Fatal("ambiguous CSR finalization accepted")
		}
	}
	var request FinalizeRequest
	if err := parseCSRFinalizePayload([]byte(`{"csr":"AQ","extension":"allowed"}`), &request); err != nil || request.CSR != "AQ" {
		t.Fatalf("ordinary CSR finalization rejected: %v", err)
	}
}
