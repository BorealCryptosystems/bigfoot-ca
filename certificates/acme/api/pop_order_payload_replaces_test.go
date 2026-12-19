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
		{name: "legacy", body: prefix + `}`},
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
