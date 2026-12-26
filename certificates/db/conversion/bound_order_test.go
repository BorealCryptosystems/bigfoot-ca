// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestBoundOrderCannotBeReassignedByConversion(t *testing.T) {
	orderEngines(t, func(t *testing.T, f *orderFixture) {
		expires := time.Now().UTC().Add(time.Hour)
		name := acme.Identifier{Type: acme.DNS, Value: "leaf.example.test"}
		account := f.account
		az := &acme.Authorization{
			AccountID: account.ID, Identifier: name, ExpiresAt: expires, Status: acme.StatusPending,
			Challenges: []*acme.Challenge{{
				AccountID: account.ID, Status: acme.StatusPending, Type: acme.HTTP01, Value: name.Value,
			}},
		}
		o := &acme.Order{
			AccountID: account.ID, ProvisionerID: account.ProvisionerID,
			Identifiers: []acme.Identifier{name}, ExpiresAt: expires, Status: acme.StatusPending,
			Assignment: &registry.Assignment{
				Authority: uuid.New(), Epoch: 1,
				Revision: registry.Revision{Number: 2, Candidate: orderID("active")},
				Path:     f.path, Policy: orderID("initial policy"),
			},
		}
		rawPolicy, err := json.Marshal(provisioner.ACMEOrderPolicy{
			Version: 1, MinDuration: time.Minute, MaxDuration: 24 * time.Hour,
		})
		sourceMust(t, err)
		o.InitialPolicyJSON = rawPolicy
		sourceMust(t, f.db.CreateBoundOrder(t.Context(), o, []*acme.Authorization{az}))
		src := f.freeze(t)
		snapshot, err := readSource(src)
		if err != errSource || snapshot == nil || !slices.Contains(snapshot.Unknown, "ACME order reconciliation") {
			t.Fatal("incompatible order was not rejected at the import boundary", err)
		}
	})
}
