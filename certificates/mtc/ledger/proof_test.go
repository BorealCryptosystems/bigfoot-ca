// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestHistoricalRootsAndConsistencyMatchReferenceTree(t *testing.T) {
	j, err := Open(filepath.Join(t.TempDir(), "nodes.db"),
		"oid/1.3.6.1.4.1.32473.1.0.0", 25)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var entries [][]byte
	for i := byte(1); i <= 25; i++ {
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{i}})
		if err != nil {
			t.Fatal(err)
		}
		var id [32]byte
		id[0] = i
		if _, err := j.Append(id, entry); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	full, err := merkle.NewTree(entries, 25)
	if err != nil {
		t.Fatal(err)
	}
	for size := uint64(0); size <= 25; size++ {
		root, err := j.RootAt(size)
		if err != nil {
			t.Fatal(err)
		}
		reference, err := merkle.NewTree(entries[:int(size)], 25)
		if err != nil || root != reference.Root() {
			t.Fatalf("root at %d differs from the reference tree: %x, %v", size, root, err)
		}
		for old := uint64(0); old <= size; old++ {
			got, err := j.ConsistencyProof(old, size)
			if err != nil {
				t.Fatal(err)
			}
			want, err := full.ConsistencyProof(0, old, size)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("proof %d -> %d differs from the reference tree: %x, %x, %v", old, size, got, want, err)
			}
			if old > 0 {
				oldRoot, err := j.RootAt(old)
				if err != nil || !merkle.VerifyConsistency(size, 0, old, got, oldRoot, root) {
					t.Fatalf("proof %d -> %d invalid: %v", old, size, err)
				}
			}
		}
		for start := uint64(0); start < size; start++ {
			for end := start + 1; end <= size; end++ {
				if !merkle.ValidSubtree(start, end) {
					continue
				}
				gotConsistency, err := j.SubtreeConsistencyProof(start, end, size)
				wantConsistency, referenceErr := reference.ConsistencyProof(start, end, size)
				if err != nil || referenceErr != nil || !reflect.DeepEqual(gotConsistency, wantConsistency) {
					t.Fatalf("subtree consistency [%d,%d) at %d differs: %v, %v", start, end, size, err, referenceErr)
				}
				for index := start; index < end; index++ {
					got, err := j.InclusionProof(start, end, index)
					want, referenceErr := reference.InclusionProof(start, end, index)
					if err != nil || referenceErr != nil || !reflect.DeepEqual(got, want) {
						t.Fatalf("inclusion [%d,%d) at %d differs: %v, %v", start, end, index, err, referenceErr)
					}
				}
			}
		}
	}
	if _, err := j.InclusionProof(0, 26, 0); err == nil {
		t.Fatal("out of range inclusion accepted")
	}
}

func TestPrepareCheckpointIsDurableAndBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(path, "oid/1.3.6.1.4.1.32473.1.0.0", 5)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	for i := byte(1); i <= 3; i++ {
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{i}})
		if err != nil {
			t.Fatal(err)
		}
		var id [32]byte
		id[0] = i
		if _, err := j.Append(id, entry); err != nil {
			t.Fatal(err)
		}
	}
	prepared, ok, err := j.Prepare(2)
	if err != nil || !ok || prepared.Candidate.Size != 2 {
		t.Fatalf("first bounded checkpoint: %v, %v, %v", prepared, ok, err)
	}
	if retry, ok, err := j.Prepare(5); err != nil || !ok || retry != prepared {
		t.Fatalf("pending candidate changed: %v, %v, %v", retry, ok, err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = Open(path, "oid/1.3.6.1.4.1.32473.1.0.0", 5)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if retry, ok, err := j.Pending(); err != nil || !ok || retry != prepared {
		t.Fatalf("pending after restart: %v, %v, %v", retry, ok, err)
	}
	if _, err := j.MirrorRecords(0, 3, 2); err == nil {
		t.Fatal("oversized mirror batch accepted")
	}
	if records, err := j.MirrorRecords(0, 2, 2); err != nil || len(records) != 2 ||
		records[0].RequestID == records[1].RequestID {
		t.Fatalf("mirror interval: %v, %v", records, err)
	}
}
