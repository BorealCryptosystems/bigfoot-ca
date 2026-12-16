// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestJournalIncrementalRootAndRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mtc.db")
	j, err := Open(path, "oid/1.3.6.1.4.1.32473.1.0.0", 32)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var entries [][]byte
	for i := byte(1); i <= 32; i++ {
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{i}})
		if err != nil {
			t.Fatal(err)
		}
		var id [32]byte
		id[0] = i
		index, err := j.Append(id, entry)
		if err != nil || index != uint64(i-1) {
			t.Fatalf("append %d: index %d, err %v", i, index, err)
		}
		entries = append(entries, entry)
		want, err := merkle.NewTree(entries, 32)
		if err != nil {
			t.Fatal(err)
		}
		state, err := j.State()
		if err != nil || state.Size != uint64(i) || state.Root != want.Root() {
			t.Fatalf("root after %d: %v, %v", i, state, err)
		}
		got, err := j.Entry(index)
		if err != nil || string(got) != string(entry) {
			t.Fatalf("entry %d: %x, %v", i, got, err)
		}
	}
	var firstID [32]byte
	firstID[0] = 1
	if index, err := j.Append(firstID, entries[0]); err != nil || index != 0 {
		t.Fatalf("idempotent append: index %d, err %v", index, err)
	}
	if _, err := j.Append(firstID, entries[1]); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting retry: %v", err)
	}
	var extraID [32]byte
	extraID[0] = 33
	if _, err := j.Append(extraID, entries[0]); !errors.Is(err, ErrLimit) {
		t.Fatalf("capacity: %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = Open(path, "oid/1.3.6.1.4.1.32473.1.0.0", 32)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	state, err := j.State()
	if err != nil || state.Size != 32 {
		t.Fatalf("reopened state: %v, %v", state, err)
	}
}

func TestJournalRejectsMalformedEntryAndOriginChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mtc.db")
	j, err := Open(path, "oid/1.3.6.1.4.1.32473.1.0.0", 1)
	if err != nil {
		t.Fatal(err)
	}
	var id [32]byte
	id[0] = 1
	if _, err := j.Append(id, []byte{0xff}); err == nil {
		t.Fatal("malformed entry accepted")
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, "oid/1.3.6.1.4.1.32473.2.0.0", 1); !errors.Is(err, ErrConflict) {
		t.Fatalf("origin changed: %v", err)
	}
}

func TestAppendBatchIsAtomic(t *testing.T) {
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	j, err := Open(filepath.Join(t.TempDir(), "mirror.db"), origin, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var records []Record
	var entries [][]byte
	for i := byte(1); i <= 2; i++ {
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{i}})
		if err != nil {
			t.Fatal(err)
		}
		var id [32]byte
		id[0] = i
		records = append(records, Record{RequestID: id, Wire: entry})
		entries = append(entries, entry)
	}
	tree, err := merkle.NewTree(entries, 2)
	if err != nil {
		t.Fatal(err)
	}
	candidate := checkpoint.Candidate{
		State:        checkpoint.State{Origin: origin, Size: 2, Root: tree.Root()},
		PreviousRoot: merkle.EmptyHash(),
	}
	bad := candidate
	bad.Root = merkle.EmptyHash()
	if err := j.AppendBatch(records, bad); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong root: %v", err)
	}
	if state, err := j.State(); err != nil || state.Size != 0 {
		t.Fatalf("partial batch after refusal: %v, %v", state, err)
	}
	if err := j.AppendBatch(records, candidate); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendBatch(records, candidate); err != nil {
		t.Fatalf("same batch retry: %v", err)
	}
	if state, err := j.State(); err != nil || state.Size != 2 || state.Root != tree.Root() {
		t.Fatalf("committed batch: %v, %v", state, err)
	}
}
