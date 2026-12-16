// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestAppendWithIndexConcurrentAndRetry(t *testing.T) {
	j, err := Open(filepath.Join(t.TempDir(), "journal.db"),
		"oid/1.3.6.1.4.1.32473.1.0.1", 64)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	const count = 32
	var wg sync.WaitGroup
	errors := make(chan error, count)
	indexes := make(chan uint64, count)
	for i := byte(1); i <= count; i++ {
		wg.Add(1)
		go func(idByte byte) {
			defer wg.Done()
			var id [32]byte
			id[0] = idByte
			index, err := j.AppendWithIndex(id, func(index uint64) ([]byte, error) {
				var data [9]byte
				data[0] = idByte
				binary.BigEndian.PutUint64(data[1:], index)
				return merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: data[:]})
			})
			if err != nil {
				errors <- err
				return
			}
			indexes <- index
		}(i)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Fatal(err)
	}
	close(indexes)
	seen := make(map[uint64]bool)
	for index := range indexes {
		if seen[index] {
			t.Fatalf("duplicate index %d", index)
		}
		seen[index] = true
		entry, err := j.Entry(index)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := merkle.ParseLogEntry(entry)
		if err != nil || binary.BigEndian.Uint64(parsed.Data[1:]) != index {
			t.Fatalf("entry at %d has wrong serial: %v", index, err)
		}
	}
	if len(seen) != count {
		t.Fatalf("got %d entries", len(seen))
	}
	var id [32]byte
	id[0] = 1
	if _, err := j.AppendWithIndex(id, func(index uint64) ([]byte, error) {
		return merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte("changed")})
	}); err == nil {
		t.Fatal("conflicting retry accepted")
	}
}

func TestIssuancePayloadPersistsWithoutSecretCopies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	origin := "oid/1.3.6.1.4.1.32473.1.0.1"
	j, err := Open(path, origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	var id [32]byte
	id[0] = 9
	build := func(index uint64) ([]byte, []byte, error) {
		var number [8]byte
		binary.BigEndian.PutUint64(number[:], index)
		entry, err := merkle.MarshalLogEntry(merkle.LogEntry{
			Type: 1, Data: number[:],
		})
		return entry, []byte("public unsigned tbs"), err
	}
	if index, err := j.AppendIssuance(id, build); err != nil || index != 0 {
		t.Fatalf("append: %d, %v", index, err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = Open(path, origin, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	index, payload, err := j.IssuancePayload(id)
	if err != nil || index != 0 || !bytes.Equal(payload, []byte("public unsigned tbs")) {
		t.Fatalf("reopened payload: %d, %q, %v", index, payload, err)
	}
	if index, err := j.AppendIssuance(id, build); err != nil || index != 0 {
		t.Fatalf("idempotent retry: %d, %v", index, err)
	}
	_, err = j.AppendIssuance(id, func(index uint64) ([]byte, []byte, error) {
		entry, _, err := build(index)
		return entry, []byte("substituted"), err
	})
	if err != ErrConflict {
		t.Fatalf("changed payload accepted: %v", err)
	}
}
