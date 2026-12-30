// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func TestRevocationViewPreservesCredentialModes(t *testing.T) {
	policy := decision.Policy{Scope: decision.Scope{Population: "vpn"}}
	self := visibleRevocations([]RevocationGrant{{Policy: policy, Self: true}})
	token := visibleRevocations([]RevocationGrant{{Policy: policy, Token: true}})
	left, err := json.Marshal(self)
	if err != nil {
		t.Fatal(err)
	}
	right, err := json.Marshal(token)
	if err != nil || bytes.Equal(left, right) || !self[0].Self || self[0].Token || token[0].Self || !token[0].Token {
		t.Fatal("revocation credential modes were lost", err)
	}
}

func TestPolicyViewRedactsAllExceptionsWithoutMutation(t *testing.T) {
	grant := decision.Exception{Owner: "private-owner", Reason: "private-reason", RiskReference: "private-reference"}
	for _, original := range []decision.Policy{{Exception: &grant}, {Exceptions: []decision.Exception{grant}}} {
		view := visiblePolicy(original)
		raw, err := json.Marshal(view)
		if err != nil || bytes.Contains(raw, []byte("private-")) {
			t.Fatal("private exception attribution escaped projection", err)
		}
		if original.ExceptionGrants()[0].Owner != grant.Owner {
			t.Fatal("projection mutated original authorization")
		}
	}
}
