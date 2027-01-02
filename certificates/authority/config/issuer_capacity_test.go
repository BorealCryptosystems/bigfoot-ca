// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

func TestIssuerPrincipalLimits(t *testing.T) {
	f := planSetup(t)
	doc := f.doc("active")
	binding := doc["issuerBindings"].([]planJSON)[0]
	binding["population"] = "production"
	identities := make([]string, 50001)
	for i := range identities {
		d := sha256.Sum256([]byte(fmt.Sprint(i)))
		identities[i] = hex.EncodeToString(d[:])
	}
	parse := func(data []byte) (*IssuerPlan, error) {
		return ParseIssuerPlan(data, "ca.json", IssuerInputs{})
	}
	reject := func(data []byte) {
		t.Helper()
		if _, err := parse(data); err == nil {
			t.Fatal("invalid principal assignment accepted")
		}
	}
	binding["principals"] = identities[:4097]
	reject(planBytes(t, doc))
	binding["principals"] = identities[:4096]
	old, err := parse(planBytes(t, doc))
	checkPlan(t, err)
	if old.Spec().PrincipalLimit() != 4096 {
		t.Fatal("unexpected default")
	}
	for _, limit := range []int{128, 8192, 50000} {
		doc["maxPopulationPrincipals"] = limit
		for _, n := range []int{limit - 1, limit, limit + 1} {
			binding["principals"] = identities[:n]
			raw := planBytes(t, doc)
			if n > limit {
				reject(raw)
				continue
			}
			plan, err := parse(raw)
			checkPlan(t, err)
			if plan.Spec().PrincipalLimit() != limit || len(plan.Spec().Bindings[0].Principals) != n {
				t.Fatal("truncated or substituted principals")
			}
			if n == 50000 {
				if len(raw) <= 2<<20 {
					t.Fatal("insufficient fixture")
				}
				t.Logf("explicit plan bytes=%d principals=%d", len(raw), n)
				catalog, ref, err := plan.PrepareRevision(f.store, f.proposal(), f.sources, []identity.PublicKey{}, f.at)
				checkPlan(t, err)
				checkPlan(t, catalog.Close())
				doc["maxPopulationPrincipals"] = 128
				if _, err := parse(planBytes(t, doc)); !errors.Is(err, registry.ErrPopulationLimit) || !errors.Is(err, ErrIssuerPlan) {
					t.Fatalf("missing reduction diagnostic: %v", err)
				}
				stored, err := f.store.LoadProposal(ref)
				checkPlan(t, err)
				if !plan.Spec().Equal(stored.Spec) {
					t.Fatal("lowering the limit changed history")
				}
				doc["maxPopulationPrincipals"] = limit
			}
		}
	}
	binding["principals"] = identities[:1]
	for _, bad := range []any{nil, 0, -1, 1.5, "10", false, int64(2147483648)} {
		doc["maxPopulationPrincipals"] = bad
		reject(planBytes(t, doc))
	}
	doc["maxPopulationPrincipals"] = 128
	raw := planBytes(t, doc)
	reject(bytes.Replace(raw, []byte("\"maxPopulationPrincipals\":128"), []byte("\"maxPopulationPrincipals\":128,\"maxPopulationPrincipals\":128"), 1))
	reject(bytes.Replace(raw, []byte("maxPopulationPrincipals"), []byte("MaxPopulationPrincipals"), 1))
	binding["principals"] = []string{identities[0], identities[0]}
	reject(planBytes(t, doc))
	altered := old.Spec()
	altered.MaxPopulationPrincipals = 128
	if registry.ValidateRevisionSpec(altered) == nil {
		t.Fatal("excessive new assignment")
	}
}
