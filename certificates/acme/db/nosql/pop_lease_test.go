// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
)

func TestPoPLeaseRejectsSecondAdapterOnSameHandle(t *testing.T) {
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "lease.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	first, err := newMigratedACMEStore(t, store)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newMigratedACMEStore(t, store)
	if err != nil {
		t.Fatal(err)
	}
	release, err := first.AcquirePoPLease()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.AcquirePoPLease(); err == nil {
		t.Fatal("second adapter acquired the same PoP database")
	}
	release()
	release()
	if again, err := second.AcquirePoPLease(); err != nil {
		t.Fatalf("released PoP database remains occupied: %v", err)
	} else {
		again()
	}
}
