// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestCandidateValidation(t *testing.T) {
	valid := Candidate{
		State:        State{Origin: "oid/1.3.6.1.4.1.32473.1.0.0", Size: 1, Root: merkle.LeafHash([]byte("entry"))},
		PreviousRoot: merkle.EmptyHash(),
	}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	id, err := valid.ID()
	if err != nil || id == [32]byte{} {
		t.Fatalf("candidate ID: %x, %v", id, err)
	}
	changed := valid
	changed.Root = merkle.EmptyHash()
	changedID, err := changed.ID()
	if err != nil || changedID == id {
		t.Fatalf("changed root reused candidate ID: %x, %v", changedID, err)
	}
	for _, candidate := range []Candidate{
		{State: State{Origin: "", Size: 1}},
		{State: State{Origin: "bad\norigin", Size: 1}},
		{State: State{Origin: valid.Origin, Size: 0, Root: valid.Root}},
		{State: valid.State, PreviousSize: 1, PreviousRoot: valid.Root},
	} {
		if err := candidate.Validate(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid candidate accepted: %+v, %v", candidate, err)
		}
	}
}
