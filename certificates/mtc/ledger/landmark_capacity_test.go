// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// The relying party counts active landmarks, not the header or the
// mandatory expired predecessor. Neither writer nor reader may truncate.
func TestLandmarkActiveLimitAndRecovery(t *testing.T) {
	const limit = 256
	j, err := Open(filepath.Join(t.TempDir(), "journal.db"), "example.test", limit+1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := j.Close(); err != nil {
			t.Error(err)
		}
	}()
	entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 0})
	if err != nil {
		t.Fatal(err)
	}
	first := time.Unix(1_800_000_000, 0)
	const lifetime = time.Hour
	appendLandmark := func(n uint64) {
		t.Helper()
		var id [32]byte
		binary.BigEndian.PutUint64(id[:8], n)
		if _, err := j.Append(id, entry); err != nil {
			t.Fatal(err)
		}
		publishUnitHead(t, j)
		now := first.Add(time.Duration(n-1) * time.Second)
		expiry := func([]byte) (int64, error) {
			return now.Add(lifetime).Unix(), nil
		}
		item, err := j.AllocateLandmark(now, time.Second, lifetime, expiry)
		if err != nil || item.Number != n || item.Size != n {
			t.Fatalf("allocation %d: %+v, %v", n, item, err)
		}
	}
	for n := uint64(1); n <= limit; n++ {
		appendLandmark(n)
	}
	now := first.Add(limit * time.Second)
	encode := func(at time.Time, count int, predecessor uint64) []byte {
		t.Helper()
		latest, items, err := j.ActiveLandmarks(at, count)
		if err != nil || len(items) != count+1 || latest != uint64(count)+predecessor ||
			items[count].Number != predecessor || items[count].ActiveAt(at) {
			t.Fatalf("latest=%d rows=%d predecessor=%d: %v", latest, len(items), predecessor, err)
		}
		wire, err := MarshalActiveLandmarks(latest, items, at)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Count(wire, []byte{'\n'}) != count+2 {
			t.Fatal("wrong landmarks line count")
		}
		return wire
	}
	check := func(at time.Time, predecessor uint64) {
		t.Helper()
		wire := encode(at, limit, predecessor)
		_, items, err := ParseActiveLandmarks(wire, at, len(wire), limit)
		if err != nil || len(items) != limit+1 || items[limit].Number != predecessor {
			t.Fatalf("at capacity: %v", err)
		}
		last := bytes.LastIndexByte(wire[:len(wire)-1], '\n')
		if _, _, err := ParseActiveLandmarks(wire[:last+1], at, len(wire), limit); err == nil {
			t.Fatal("missing predecessor accepted")
		}
	}
	check(now, 0)
	appendLandmark(limit + 1)
	if _, _, err := j.ActiveLandmarks(now, limit); !errors.Is(err, ErrLimit) {
		t.Fatalf("257 active landmarks: %v", err)
	}
	wire := encode(now, limit+1, 0)
	if _, _, err := ParseActiveLandmarks(wire, now, len(wire), limit); !errors.Is(err, ErrLimit) {
		t.Fatalf("reader accepted more than %d active landmarks: %v", limit, err)
	}
	// At expiry the previous first active item becomes the
	// predecessor. The journal has not been purged or rewritten.
	check(first.Add(lifetime), 1)
}
