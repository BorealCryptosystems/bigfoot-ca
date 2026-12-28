// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func publishUnitHead(t *testing.T, j *Journal) {
	t.Helper()
	state, err := j.State()
	if err != nil {
		t.Fatal(err)
	}
	err = j.write(func(tx database.WriteTransaction) error {
		var value [stateBytes]byte
		binary.BigEndian.PutUint64(value[:8], state.Size)
		copy(value[8:], state.Root[:])
		return tx.Set(metaBucket, publishedKey, value[:])
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLandmarkAllocationAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(path, "example.test", 8)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 0})
	if err != nil {
		t.Fatal(err)
	}
	for i := byte(1); i <= 2; i++ {
		var id [32]byte
		id[0] = i
		if _, err := j.Append(id, entry); err != nil {
			t.Fatal(err)
		}
	}
	publishUnitHead(t, j)
	now := time.Unix(1_800_000_000, 0)
	expiry := func([]byte) (int64, error) { return now.Add(2 * time.Hour).Unix(), nil }
	first, err := j.AllocateLandmark(now, time.Hour, time.Hour, expiry)
	if err != nil || first.Number != 1 || first.Size != 2 ||
		first.Expires != now.Add(2*time.Hour).Unix() {
		t.Fatalf("first landmark: %+v, %v", first, err)
	}
	if _, err := j.AllocateLandmark(now.Add(time.Minute), time.Hour,
		time.Hour, expiry); !errors.Is(err, ErrLandmarkPending) {
		t.Fatalf("duplicate cadence: %v", err)
	}
	got, err := j.FirstLandmarkAfter(1)
	if err != nil || got != first {
		t.Fatalf("lookup: %+v, %v", got, err)
	}
	if _, err := j.FirstLandmarkAfter(2); !errors.Is(err, ErrLandmarkPending) {
		t.Fatalf("uncovered index: %v", err)
	}
	latest, active, err := j.ActiveLandmarks(now, 2)
	if err != nil || latest != 1 || len(active) != 2 || active[1].Number != 0 {
		t.Fatalf("active sequence: %d, %+v, %v", latest, active, err)
	}
	wire, err := MarshalActiveLandmarks(latest, active, now)
	if err != nil || !bytes.Equal(wire, []byte("1\n2 1800007200\n0 0\n")) {
		t.Fatalf("C2SP wire: %q, %v", wire, err)
	}
	if _, parsed, err := ParseActiveLandmarks(wire, now, 128, 2); err != nil ||
		len(parsed) != 2 || parsed[0].Size != 2 {
		t.Fatalf("C2SP parse: %+v, %v", parsed, err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j, err = Open(path, "example.test", 8)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	got, err = j.FirstLandmarkAfter(0)
	if err != nil || got != first {
		t.Fatalf("reopened landmark: %+v, %v", got, err)
	}
}

func TestLandmarkRejectsMalformedAndConcurrentTransitions(t *testing.T) {
	j, err := Open(filepath.Join(t.TempDir(), "journal.db"), "example.test", 4)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	entry, _ := merkle.MarshalLogEntry(merkle.LogEntry{Type: 0})
	var id [32]byte
	id[0] = 1
	if _, err := j.Append(id, entry); err != nil {
		t.Fatal(err)
	}
	publishUnitHead(t, j)
	now := time.Unix(1_800_000_000, 0)
	if _, err := j.AllocateLandmark(now, time.Hour, time.Hour,
		func([]byte) (int64, error) { return 0, ErrCorrupt }); err == nil {
		t.Fatal("bad entry expiry accepted")
	}
	var group sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := j.AllocateLandmark(now, time.Hour, time.Hour,
				func([]byte) (int64, error) { return now.Unix(), nil })
			results <- err
		}()
	}
	group.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrLandmarkPending) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("allocations committed: %d", successes)
	}
	for _, bad := range [][]byte{
		[]byte("1\n1 1800003600\n0 0"),
		[]byte("01\n1 1800003600\n0 0\n"),
		[]byte("1\n1 1800003600 \n0 0\n"),
		[]byte("1\n1 1800003600\n0 0\nextra\n"),
	} {
		if _, _, err := ParseActiveLandmarks(bad, now, 128, 2); err == nil {
			t.Fatalf("malformed C2SP landmarks accepted: %q", bad)
		}
	}
}
