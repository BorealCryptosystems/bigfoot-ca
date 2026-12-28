// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"path/filepath"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// This view delegates every operation to an actual nosql store. It does not
// synthesize responses or simulate an application component.
type ownershipCapabilityView struct{ database.DurableStore }
type ownershipWithoutCapability struct{ database.DB }

func TestScopedPolicyOwnershipCapability(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := nosql.New(driver, filepath.Join(t.TempDir(), "store"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error(err)
				}
			})
			capability, ok := raw.(database.DurableStore)
			if !ok {
				t.Fatal("real driver lacks declared durable capability")
			}
			view := ownershipCapabilityView{capability}
			for _, store := range []database.DB{raw, view, &authoritydb.DB{DB: view}} {
				policy := &DB{db: store, authorityID: "authority"}
				if !policy.SupportsScopedPolicies() {
					t.Fatal("exclusive store capability refused")
				}
			}
			policy := &DB{db: ownershipWithoutCapability{raw}, authorityID: "authority"}
			if policy.SupportsScopedPolicies() {
				t.Fatal("undisclosed ownership capability accepted")
			}
			if (&DB{}).SupportsScopedPolicies() || (*DB)(nil).SupportsScopedPolicies() ||
				(&DB{db: (*authoritydb.DB)(nil)}).SupportsScopedPolicies() {
				t.Fatal("missing store accepted")
			}
		})
	}
}
