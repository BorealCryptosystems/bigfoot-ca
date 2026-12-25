// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestACMEReplacementPolicy(t *testing.T) {
	for _, mode := range []string{"", "exact", "overlap"} {
		var extra string
		if mode != "" {
			extra = `,"replacementIdentifierPolicy":"` + mode + `"`
		}
		var list List
		if err := json.Unmarshal([]byte(`[{"type":"ACME","name":"acme"`+extra+`}]`), &list); err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 {
			t.Fatal("missing ACME provisioner")
		}
		p := list[0].(*ACME)
		if p.ReplacementIdentifierPolicy != mode || p.ValidateProfileSettings(false) != nil {
			t.Fatalf("invalid policy round trip %q", mode)
		}
		encoded, err := json.Marshal(p)
		if err != nil || strings.Contains(string(encoded), "replacementIdentifierPolicy") != (mode != "") {
			t.Fatalf("incorrect serialization for %q: %v", mode, err)
		}
	}
	for _, raw := range []string{
		`"replacementIdentifierPolicy":""`,
		`"replacementIdentifierPolicy":"other"`,
		`"replacementIdentifierPolicy":"Overlap"`,
		`"ReplacementIdentifierPolicy":"overlap"`,
		`"replacementIdentifierPolicy":null`,
		`"replacementIdentifierPolicy":false`,
		`"replacementIdentifierPolicy":"exact","replacementIdentifierPolicy":"overlap"`,
	} {
		var list List
		if json.Unmarshal([]byte(`[{"type":"ACME","name":"acme",`+raw+`}]`), &list) == nil {
			t.Fatalf("invalid policy accepted: %s", raw)
		}
	}
	var list List
	if json.Unmarshal([]byte(`[{"type":"JWK","name":"other","replacementIdentifierPolicy":"overlap"}]`), &list) == nil {
		t.Fatal("ACME policy accepted for another provisioner")
	}
}
