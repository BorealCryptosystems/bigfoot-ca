// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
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

func TestOfflineIndexOwnershipCapability(t *testing.T) {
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
			for _, store := range []database.DB{raw, view} {
				owner := &authoritydb.DB{DB: store}
				opened, err := NewForOfflineV3IndexAudit(t.Context(), owner, "", nil)
				if err != nil || opened == nil || !opened.offlineOrderMaintenance {
					t.Fatal("exclusive store capability refused", err)
				}
				if _, err := NewForOfflineV3IndexAudit(t.Context(), owner, "maintenance", []string{"writer"}); err == nil {
					t.Fatal("foreign maintenance identities accepted for a local store")
				}
			}
			owner := &authoritydb.DB{DB: ownershipWithoutCapability{raw}}
			if _, err := NewForOfflineV3IndexAudit(t.Context(), owner, "", nil); err == nil {
				t.Fatal("undisclosed ownership capability accepted")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := NewForOfflineV3IndexAudit(ctx, &authoritydb.DB{DB: view}, "", nil); !errors.Is(err, context.Canceled) {
				t.Fatal("audit cancellation cause lost", err)
			}
			if _, err := NewForOfflineV3IndexAudit(t.Context(), nil, "", nil); err == nil {
				t.Fatal("absent owner admitted")
			}
		})
	}
}
