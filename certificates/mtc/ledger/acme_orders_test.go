// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestACMEOrderBindingsPersistAndRemainBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.db")
	const origin = "oid/1.3.6.1.4.1.32473.1.0.0"
	j, err := Open(path, origin, 3)
	if err != nil {
		t.Fatal(err)
	}
	refs := make([]ACMEOrderRef, 3)
	for i := range refs {
		refs[i] = ACMEOrderRef{
			OrderID: "order", AccountID: "account",
			ProvisionerID: "provisioner",
		}
		refs[i].RequestID[0] = byte(i + 1)
		refs[i].CSRHash[0] = byte(i + 1)
	}
	if err := j.BindACMEOrder(refs[0], 2); err != nil {
		t.Fatal(err)
	}
	if submitted, err := j.ACMEOrderSubmitted(refs[0].RequestID); err != nil || submitted {
		t.Fatalf("unsubmitted binding: %v, %v", submitted, err)
	}
	if err := j.BindACMEOrder(refs[0], 2); err != nil {
		t.Fatalf("idempotent binding: %v", err)
	}
	changed := refs[0]
	changed.AccountID = "other"
	if err := j.BindACMEOrder(changed, 2); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed owner: %v", err)
	}
	if err := j.BindACMEOrder(refs[1], 2); err != nil {
		t.Fatal(err)
	}
	if err := j.BindACMEOrder(refs[2], 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("configured outstanding limit: %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = Open(path, origin, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	first, err := j.ACMEOrdersAfter([32]byte{}, 1)
	if err != nil || len(first) != 1 || first[0] != refs[0] {
		t.Fatalf("first page: %v, %v", first, err)
	}
	second, err := j.ACMEOrdersAfter(first[0].RequestID, 1)
	if err != nil || len(second) != 1 || second[0] != refs[1] {
		t.Fatalf("second page: %v, %v", second, err)
	}
	end, err := j.ACMEOrdersAfter(second[0].RequestID, 1)
	if err != nil || len(end) != 0 {
		t.Fatalf("end page: %v, %v", end, err)
	}
	if err := j.ForgetACMEOrder(changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("foreign owner removal: %v", err)
	}
	if err := j.ForgetACMEOrder(refs[0]); err != nil {
		t.Fatal(err)
	}
	if err := j.BindACMEOrder(refs[2], 2); err != nil {
		t.Fatalf("capacity after completion: %v", err)
	}
	if err := j.BindACMEOrder(ACMEOrderRef{}, 2); err == nil {
		t.Fatal("empty binding accepted")
	}
}
