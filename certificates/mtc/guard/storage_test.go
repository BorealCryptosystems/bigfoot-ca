// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

func storageCandidate(t *testing.T) (checkpoint.Candidate, [32]byte) {
	t.Helper()
	candidate := checkpoint.Candidate{
		State:        checkpoint.State{Origin: testOrigin, Size: 1, Root: merkle.LeafHash([]byte("first"))},
		PreviousRoot: merkle.EmptyHash(),
	}
	id, err := candidate.ID()
	if err != nil {
		t.Fatal(err)
	}
	return candidate, id
}

func TestGuardFencedReceiptSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	store, err := Open(path, testOrigin, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.EnableFencedProtocol(); err != nil {
		t.Fatal(err)
	}
	candidate, id := storageCandidate(t)
	digest, err := ReserveDigest(id, candidate, nil)
	if err != nil {
		t.Fatal(err)
	}
	claim := effect.Claim{Generation: 1, ID: [32]byte{1}, Digest: digest, Kind: ReserveEffectKind}
	if _, err := store.Reserve(id, candidate, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("unscoped reserve bypassed protocol: %v", err)
	}
	reply, err := store.ReserveFenced(claim, id, candidate, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(path, testOrigin, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if enabled, err := store.FencedProtocol(); err != nil || !enabled {
		t.Fatalf("protocol lost: %v", err)
	}
	again, err := store.ReserveFenced(claim, id, candidate, nil)
	if err != nil || !bytes.Equal(reply, again) {
		t.Fatalf("durable reply changed: %v", err)
	}
	stored, found, err := store.LookupEffect(claim.ID)
	if err != nil || !found || !stored.Complete || stored.Claim != claim || !bytes.Equal(stored.Bytes, reply) {
		t.Fatalf("effect receipt unavailable: %v", err)
	}
	bad := claim
	bad.Digest[0] ^= 1
	if _, err := store.ReserveFenced(bad, id, candidate, nil); !errors.Is(err, checkpoint.ErrInvalid) {
		t.Fatalf("unbound digest accepted: %v", err)
	}
	digest, err = ConfirmDigest(id)
	if err != nil {
		t.Fatal(err)
	}
	confirmation := effect.Claim{Generation: 1, ID: [32]byte{2}, Digest: digest, Kind: ConfirmEffectKind}
	confirmed, err := store.ConfirmFenced(confirmation, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ConfirmFenced(claim, id); !errors.Is(err, checkpoint.ErrInvalid) {
		t.Fatalf("wrong effect kind accepted: %v", err)
	}
	again, err = store.ConfirmFenced(confirmation, id)
	if err != nil || !bytes.Equal(confirmed, again) {
		t.Fatalf("confirmation changed: %v", err)
	}
	latest, found, err := store.Latest()
	if err != nil || !found || !latest.Confirmed || latest.Candidate != candidate {
		t.Fatalf("confirmation lost: %v", err)
	}
}

func TestGuardCorruptRecordIsNotAbsent(t *testing.T) {
	for _, mode := range []string{"missing-table", "invalid-record", "oversize-record", "invalid-mode"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "guard.db")
			var store *Store
			if mode == "missing-table" {
				db, err := openStore(path)
				if err != nil {
					t.Fatal(err)
				}
				store = &Store{db: db, origin: testOrigin, maxReservations: 2}
			} else {
				var err error
				store, err = Open(path, testOrigin, 2)
				if err != nil {
					t.Fatal(err)
				}
			}
			defer store.Close()
			_, id := storageCandidate(t)
			if mode != "missing-table" {
				size := effect.MaxPublicSnapshotBytes + 1
				err := store.db.Modify(context.Background(), database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: size},
					func(tx database.WriteTransaction) error {
						if mode == "invalid-mode" {
							return tx.Set(metaBucket, fencedModeKey, []byte{3})
						}
						data := []byte{1}
						if mode == "oversize-record" {
							data = make([]byte, size)
						}
						return tx.Set(reservationsBucket, id[:], data)
					})
				if err != nil {
					t.Fatal(err)
				}
			}
			if mode == "invalid-mode" {
				if _, err := store.FencedProtocol(); !errors.Is(err, ErrCorrupt) {
					t.Fatalf("invalid mode: %v", err)
				}
				return
			}
			_, found, err := store.Lookup(id)
			if found || !errors.Is(err, ErrCorrupt) {
				t.Fatalf("corrupt record treated as absence: found=%v err=%v", found, err)
			}
			if mode == "missing-table" && !errors.Is(err, database.ErrTableNotFound) {
				t.Fatalf("missing cause: %v", err)
			}
			if mode == "oversize-record" && !errors.Is(err, database.ErrRecordTooLarge) {
				t.Fatalf("missing bound cause: %v", err)
			}
		})
	}
}

func TestGuardFailedOpenReleasesStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.db")
	store, err := Open(path, testOrigin, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.write(func(tx database.WriteTransaction) error {
		return tx.Set(metaBucket, countKey, []byte{1})
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(path, testOrigin, 1); !errors.Is(err, ErrCorrupt) || opened != nil {
		if opened != nil {
			_ = opened.Close()
		}
		t.Fatalf("corrupt store opened: %v", err)
	}
	// A second real open proves the failed constructor released its file lock.
	db, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.View(context.Background(), database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: 32},
		func(tx database.ReadTransaction) error {
			data, err := tx.Get(metaBucket, countKey)
			if err != nil {
				return err
			}
			if !bytes.Equal(data, []byte{1}) {
				return errors.New("failed open mutated the counter")
			}
			return nil
		}); err != nil {
		t.Fatal(err)
	}
}

func TestGuardConcurrentIdenticalReservation(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "guard.db"), testOrigin, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	candidate, id := storageCandidate(t)
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := store.Reserve(id, candidate, nil)
			if err == nil && (got.ID != id || got.Candidate != candidate || got.Confirmed) {
				err = errors.New("inconsistent reservation")
			}
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := store.read(func(tx database.ReadTransaction) error {
		count, err := tx.Get(metaBucket, countKey)
		if err != nil {
			return err
		}
		if len(count) != 8 || binary.BigEndian.Uint64(count) != 1 {
			return errors.New("duplicate reservation consumed capacity")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.EnableFencedProtocol(); !errors.Is(err, ErrConflict) {
		t.Fatalf("nonempty history changed protocol: %v", err)
	}
}
