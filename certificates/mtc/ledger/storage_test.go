// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type storageFixture struct {
	journal *Journal
	path    string
}

func newJournalStorageFixture(t *testing.T) *storageFixture {
	t.Helper()
	f := &storageFixture{path: filepath.Join(t.TempDir(), "journal.db")}
	var err error
	f.journal, err = Open(f.path, "example.test", 16)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if f.journal != nil {
			if err := f.journal.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	return f
}
func (f *storageFixture) reopen(t *testing.T) {
	t.Helper()
	if err := f.journal.Close(); err != nil {
		t.Fatal(err)
	}
	f.journal = nil
	var err error
	f.journal, err = Open(f.path, "example.test", 16)
	if err != nil {
		t.Fatal(err)
	}
}

// Payload and certificate bytes are opaque public storage fixtures here.
// Certificate parsing and signature verification belong to issuer tests.
func TestJournalStorageLargeResultsAndRestart(t *testing.T) {
	f := newJournalStorageFixture(t)
	entry, err := merkle.MarshalLogEntry(merkle.LogEntry{
		Type: 2,
		Data: bytes.Repeat([]byte{0x45}, journalRecordLimit-4),
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("public-tbs"), 30000)
	der := bytes.Repeat([]byte("public-der"), 40000)
	id := [32]byte{1}
	serial := uint64(1) << 48
	index, err := f.journal.AppendIssuance(id, func(uint64) ([]byte, []byte, error) { return entry, payload, nil })
	if err != nil || index != 0 {
		t.Fatal("append", index, err)
	}
	lookup := func() {
		t.Helper()
		gotIndex, gotEntry, gotPayload, found, err := f.journal.LookupIssuance(id, len(entry), len(payload))
		if err != nil || !found || gotIndex != 0 || !bytes.Equal(gotEntry, entry) || !bytes.Equal(gotPayload, payload) {
			t.Fatal("lookup", err)
		}
		gotEntry[0] ^= 1
		gotPayload[0] ^= 1
		_, exact, err := f.journal.IssuancePayload(id)
		if err != nil || !bytes.Equal(exact, payload) {
			t.Fatal("owned payload", err)
		}
		if _, _, _, _, err := f.journal.LookupIssuance(id, len(entry), len(payload)-1); !errors.Is(err, database.ErrRecordTooLarge) {
			t.Fatal("payload bound", err)
		}
		if _, _, _, _, err := f.journal.LookupIssuance(id, len(entry)-1, len(payload)); !errors.Is(err, database.ErrRecordTooLarge) {
			t.Fatal("entry bound", err)
		}
	}
	lookup()
	stored, err := f.journal.SaveCompletedCertificate(id, serial, der, len(der))
	if err != nil || !bytes.Equal(stored, der) {
		t.Fatal("save", err)
	}
	stored[0] ^= 1
	// A different completion cannot replace the first durable public result.
	other := bytes.Repeat([]byte{0x46}, len(der))
	stored, err = f.journal.SaveCompletedCertificate(id, serial, other, math.MaxInt)
	if err != nil || !bytes.Equal(stored, der) {
		t.Fatal("immutable first result", err)
	}
	verify := func() {
		t.Helper()
		exact, found, err := f.journal.CompletedCertificate(id, math.MaxInt)
		if err != nil || !found || !bytes.Equal(exact, der) {
			t.Fatal("completed", err)
		}
		if _, _, err := f.journal.CompletedCertificate(id, len(der)-1); !errors.Is(err, database.ErrRecordTooLarge) {
			t.Fatal("DER bound", err)
		}
		if found, err := f.journal.ContainsCompletedSerial(serial); err != nil || !found {
			t.Fatal("header-only serial lookup", err)
		}
		if found, err := f.journal.MatchesCompletedCertificate(serial, der); err != nil || !found {
			t.Fatal("exact result", err)
		}
		if found, err := f.journal.MatchesCompletedCertificate(serial, other); err != nil || found {
			t.Fatal("changed result", err)
		}
		if found, err := f.journal.MatchesCompletedCertificate(serial, []byte{1}); err != nil || found {
			t.Fatal("length mismatch", err)
		}
	}
	verify()
	f.reopen(t)
	lookup()
	verify()
	// Inspect the established logical format through nosql, without a native handle.
	if err := f.journal.readLimit(len(der)+8, func(tx database.ReadTransaction) error {
		intent, err := tx.Get(intentsBucket, id[:])
		if err != nil {
			return err
		}
		if len(intent) != 40 || binary.BigEndian.Uint64(intent[:8]) != 0 {
			return ErrCorrupt
		}
		record, err := tx.Get(completedCertificateBucket, id[:])
		if err != nil {
			return err
		}
		if binary.BigEndian.Uint64(record[:8]) != serial || !bytes.Equal(record[8:], der) {
			return ErrCorrupt
		}
		return nil
	}); err != nil {
		t.Fatal("record format", err)
	}
}

func TestJournalStorageCorruptionBeforeCallback(t *testing.T) {
	for _, name := range []string{"origin", "frontier", "entry", "intent", "marker"} {
		t.Run(name, func(t *testing.T) {
			f := newJournalStorageFixture(t)
			id := [32]byte{1}
			entry, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 0})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.journal.AppendIssuance(id, func(uint64) ([]byte, []byte, error) { return entry, []byte("public"), nil }); err != nil {
				t.Fatal(err)
			}
			key := indexKey(0)
			table, recordKey, value := metaBucket, originKey, bytes.Repeat([]byte("x"), 256)
			switch name {
			case "frontier":
				recordKey = frontierKey
				value = make([]byte, frontierBytes+1)
			case "entry":
				table = entriesBucket
				recordKey = key[:]
				value = make([]byte, journalRecordLimit+1)
			case "intent":
				table = intentsBucket
				recordKey = id[:]
				value = make([]byte, 41)
			case "marker":
				recordKey = fencedCheckpointKey
				value = []byte("v22")
			}
			if err := f.journal.writeLimit(len(value), func(tx database.WriteTransaction) error {
				return tx.Set(table, recordKey, value)
			}); err != nil {
				t.Fatal(err)
			}
			calls := 0
			_, err = f.journal.AppendAuthorizedIssuance(id,
				func(uint64) ([]byte, []byte, error) { calls++; return entry, []byte("public"), nil },
				func(uint64, []byte) error { calls++; return nil })
			if !errors.Is(err, ErrCorrupt) || !errors.Is(err, database.ErrRecordTooLarge) || calls != 0 {
				t.Fatalf("corrupt read: callbacks=%d err=%v", calls, err)
			}
		})
	}
}

func TestJournalStorageAbsentAndEmptyRecordsDiffer(t *testing.T) {
	f := newJournalStorageFixture(t)
	id := [32]byte{1}
	if submitted, err := f.journal.ACMEOrderSubmitted(id); err != nil || submitted {
		t.Fatal("absent request", err)
	}
	if err := f.journal.write(func(tx database.WriteTransaction) error {
		return tx.Set(issuancePayloadBucket, id[:], []byte{})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.journal.ACMEOrderSubmitted(id); !errors.Is(err, ErrCorrupt) {
		t.Fatal("empty orphan treated as absent", err)
	}
	if _, _, _, _, err := f.journal.LookupIssuance(id, 10, 10); !errors.Is(err, ErrCorrupt) {
		t.Fatal("empty orphan lookup", err)
	}
	if err := f.journal.Close(); err != nil {
		t.Fatal(err)
	}
	f.journal = nil
	opened, err := nosql.New(nosql.BBoltDriver, filepath.Join(t.TempDir(), "missing-tables.db"))
	if err != nil {
		t.Fatal(err)
	}
	store, ok := opened.(database.AtomicStore)
	if !ok {
		opened.Close()
		t.Fatal("atomic capability missing")
	}
	f.journal = &Journal{db: store, origin: "example.test", maxEntries: 16}
	if _, _, err := f.journal.ACMEOrderByRequestID(id); !errors.Is(err, database.ErrTableNotFound) || !errors.Is(err, ErrCorrupt) {
		t.Fatal("missing table treated as missing key", err)
	}
	calls := 0
	if _, err := f.journal.AppendWithIndex(id, func(uint64) ([]byte, error) { calls++; return []byte{}, nil }); err == nil || calls != 0 {
		t.Fatal("builder called on missing store", err)
	}
}

func TestJournalStorageCancellationAndRollback(t *testing.T) {
	f := newJournalStorageFixture(t)
	before, err := f.journal.State()
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	err = f.journal.db.Modify(cancelled, database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: journalRecordLimit},
		func(tx database.WriteTransaction) error {
			if err := tx.Set(metaBucket, sizeKey, []byte("invalid")); err != nil {
				return err
			}
			cancel()
			return nil
		})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled transaction", err)
	}
	after, err := f.journal.State()
	if err != nil || before != after {
		t.Fatal("cancelled mutation persisted", err)
	}
	abort := errors.New("local transaction rejected")
	err = f.journal.write(func(tx database.WriteTransaction) error {
		if err := tx.Set(metaBucket, sizeKey, []byte("invalid")); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal("abort diagnostic", err)
	}
	after, err = f.journal.State()
	if err != nil || before != after {
		t.Fatal("aborted mutation persisted", err)
	}
	f.reopen(t)
	after, err = f.journal.State()
	if err != nil || before != after {
		t.Fatal("rollback after restart", err)
	}
}

func TestJournalStorageOpenFailureReleasesFile(t *testing.T) {
	f := newJournalStorageFixture(t)
	if err := f.journal.write(func(tx database.WriteTransaction) error {
		return tx.Set(metaBucket, frontierKey, make([]byte, frontierBytes+1))
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.journal.Close(); err != nil {
		t.Fatal(err)
	}
	f.journal = nil
	failed, err := Open(f.path, "example.test", 16)
	if failed != nil || !errors.Is(err, database.ErrRecordTooLarge) {
		t.Fatal("corrupt open", err)
	}
	// A failed constructor must release its real store handle.
	opened, err := nosql.New(nosql.BBoltDriver, f.path, nosql.WithFileOptions(database.FileOptions{LockTimeout: 1}))
	if err != nil {
		t.Fatal("failed constructor retained handle", err)
	}
	if err := opened.Set(metaBucket, frontierKey, make([]byte, frontierBytes)); err != nil {
		opened.Close()
		t.Fatal(err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	f.journal, err = Open(f.path, "example.test", 16)
	if err != nil {
		t.Fatal("repair of public fixture", err)
	}
}
