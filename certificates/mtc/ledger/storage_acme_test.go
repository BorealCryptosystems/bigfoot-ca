// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"strings"
	"testing"
)

func TestACMEOrderRefEncodedLimit(t *testing.T) {
	j, err := Open(filepath.Join(t.TempDir(), "journal.db"), "example.test", 4)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	ref := ACMEOrderRef{
		RequestID: [32]byte{1}, CSRHash: [32]byte{2},
		OrderID: "order", AccountID: "account", ProvisionerID: "provisioner",
	}
	wire, err := json.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	ref.OrderID += strings.Repeat("x", maxACMEOrderRefBytes-len(wire))
	if err := j.BindACMEOrder(ref, 2); err != nil {
		t.Fatal(err)
	}
	got, found, err := j.ACMEOrderByRequestID(ref.RequestID)
	if err != nil || !found || got != ref {
		t.Fatal("boundary reference unreadable", err)
	}
	oversized := ref
	oversized.RequestID = [32]byte{3}
	oversized.OrderID += "x"
	err = j.BindACMEOrder(oversized, 2)
	if !errors.Is(err, ErrLimit) {
		t.Errorf("oversized binding: want ErrLimit, got %v", err)
	}
	_, found, err = j.ACMEOrderByRequestID(oversized.RequestID)
	if err != nil || found {
		t.Errorf("oversized binding persisted: found=%v err=%v", found, err)
	}
	refs, err := j.ACMEOrdersAfter([32]byte{}, 2)
	if err != nil || len(refs) != 1 || refs[0] != ref {
		t.Error("binding refusal changed valid references", err)
	}
}

func TestACMEOrderStoragePagesAndCapacity(t *testing.T) {
	f := newJournalStorageFixture(t)
	var last [32]byte
	for i := range last {
		last[i] = 255
	}
	ids := [][32]byte{{1}, {2}, last}
	for _, id := range ids {
		ref := ACMEOrderRef{RequestID: id, CSRHash: [32]byte{1}, OrderID: "order", AccountID: "account", ProvisionerID: "provisioner"}
		if err := f.journal.BindACMEOrder(ref, 3); err != nil {
			t.Fatal(err)
		}
		if err := f.journal.BindACMEOrder(ref, 1); err != nil {
			t.Fatal("identical binding at capacity", err)
		}
	}
	next := ACMEOrderRef{RequestID: [32]byte{3}, CSRHash: [32]byte{1}, OrderID: "order", AccountID: "account", ProvisionerID: "provisioner"}
	if err := f.journal.BindACMEOrder(next, 3); !errors.Is(err, ErrLimit) {
		t.Fatal("capacity", err)
	}
	for i, id := range ids {
		var after [32]byte
		if i > 0 {
			after = ids[i-1]
		}
		refs, err := f.journal.ACMEOrdersAfter(after, 1)
		if err != nil || len(refs) != 1 || refs[0].RequestID != id {
			t.Fatal("page cursor", i, err)
		}
	}
	refs, err := f.journal.ACMEOrdersAfter(last, math.MaxInt)
	if err != nil || refs == nil || len(refs) != 0 {
		t.Fatal("last cursor", err)
	}
	refs, err = f.journal.ACMEOrdersAfter([32]byte{}, math.MaxInt)
	if err != nil || len(refs) != 3 {
		t.Fatal("large limit without preallocation", err)
	}
	conflict := refs[1]
	conflict.OrderID = "other"
	if err := f.journal.ForgetACMEOrder(conflict); !errors.Is(err, ErrConflict) {
		t.Fatal("foreign deletion", err)
	}
	if err := f.journal.ForgetACMEOrder(refs[1]); err != nil {
		t.Fatal(err)
	}
	if err := f.journal.BindACMEOrder(next, 3); err != nil {
		t.Fatal("released capacity", err)
	}
	f.reopen(t)
	refs, err = f.journal.ACMEOrdersAfter([32]byte{}, 3)
	if err != nil || len(refs) != 3 || refs[1].RequestID != next.RequestID {
		t.Fatal("reopened pages", err)
	}
}
