// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"testing"
)

func FuzzKEMOrder(f *testing.F) {
	f.Add([]byte(`{"identifiers":[{"type":"pop","value":""}],"popKey":"AA"}`))
	f.Add([]byte(`{"pop":true}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		if req, err := DecodeNewOrderRequest(data); err == nil {
			_ = req.Validate()
		}
	})
}

// Challenge and finalize share the unique-member object decoder. Check
// its acceptance of an empty object against the JSON whitespace grammar.
func FuzzPoPChallengeAndFinalizeObject(f *testing.F) {
	for _, seed := range []string{
		"", "{}", " \r{\t }\n", "null", "{}{}", `{"pop":true}`,
		`{"proof":"AQ"}`, `{"proof":"A","\u0070roof":"B"}`,
		`{"proof":"A","extension":{}}`, `{"csr":""}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 65536 {
			return
		}
		fields, err := decodeUniqueJSONObject(input)
		raw := bytes.Trim(input, " \t\n\r")
		empty := len(raw) >= 2 && raw[0] == '{' && raw[len(raw)-1] == '}' &&
			len(bytes.Trim(raw[1:len(raw)-1], " \t\n\r")) == 0
		if empty != (err == nil && len(fields) == 0) {
			t.Fatal("incorrect PoP finalize object classification")
		}
		if err == nil {
			if !json.Valid(input) {
				t.Fatal("invalid challenge JSON accepted")
			}
			for _, value := range fields {
				if !json.Valid(value) {
					t.Fatal("invalid challenge member accepted")
				}
			}
		}
	})
}
