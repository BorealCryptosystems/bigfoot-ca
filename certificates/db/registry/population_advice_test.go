// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

func TestPopulationRenewalAdvice(t *testing.T) {
	d := selectionPair(t, Bolt)
	head, c := populationFixture(t, d)
	issued := issueGroupLeaf(t, d, 159, "application")
	group := &c.Groups[1]
	blocked := decision.Algorithm{Name: "ML-DSA-65"}
	good := decision.Algorithm{Name: "ECDSA", Curve: "P-256"}
	group.Policy = &decision.PopulationPolicy{
		Group: group.ID.String(), Version: 1,
		Windows: []decision.Window{{ID: "rotate", Operation: decision.Rekey, Allow: true,
			Generation: d.e3.path.Generation.String(), Profiles: []decision.Algorithm{blocked, good}}},
	}
	c.Restrictions = []decision.Restriction{{
		ID: "retire", Version: 1, Author: "operator", Reason: "retire profile", State: decision.Prohibit,
		Operations: []decision.Operation{decision.Rekey}, Roles: []decision.CryptoRole{decision.ReplacementKey},
		Profile: blocked,
	}}
	applyCatalog(t, d, head, c)
	_, err := d.s.PreviewSuccessor(d.head, issued.ID, Renew)
	var denied *PopulationError
	if !errors.As(err, &denied) || denied.Code != "NO_ACTIVE_WINDOW" {
		t.Fatalf("expected no renewal window, got %v", err)
	}
	advice := denied.Decision.RekeyProfiles
	if len(advice) != 1 || advice[0] != good {
		t.Fatalf("expected only %v, got %v", good, advice)
	}
}
