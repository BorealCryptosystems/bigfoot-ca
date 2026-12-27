// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package effect

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

var testLimits = database.TransactionLimits{MaxKeyBytes: 32, MaxValueBytes: MaxPublicSnapshotBytes}

func openTestStore(t *testing.T, path string) database.AtomicStore {
	t.Helper()
	db, err := nosql.New(nosql.BBoltDriver, path)
	if err != nil {
		t.Fatal(err)
	}
	store, ok := db.(database.AtomicStore)
	if !ok {
		t.Fatal(errors.Join(database.ErrOpNotSupported, db.Close()))
	}
	return store
}
func initializeTestStore(t *testing.T, db database.AtomicStore) {
	t.Helper()
	if err := db.Modify(context.Background(), testLimits, func(tx database.WriteTransaction) error {
		if err := tx.CreateTable([]byte("meta")); err != nil {
			return err
		}
		return InitTransaction(tx)
	}); err != nil {
		t.Fatal(err)
	}
}
func testClaim() Claim {
	return Claim{Generation: 1, ID: [32]byte{1}, Digest: [32]byte{2}, Kind: 1}
}
func TestTransactionEffectPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "effects.db")
	db := openTestStore(t, path)
	initializeTestStore(t, db)
	claim := testClaim()
	if err := db.Modify(context.Background(), testLimits, func(tx database.WriteTransaction) error {
		prior, first, err := BeginTransaction(tx, claim)
		if err != nil {
			return err
		}
		if !first || prior.Complete || prior.Claim != claim {
			return errors.New("unexpected first claim")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openTestStore(t, path)
	defer db.Close()
	initializeTestStore(t, db)
	if err := db.Modify(context.Background(), testLimits, func(tx database.WriteTransaction) error {
		prior, first, err := BeginTransaction(tx, claim)
		if err != nil {
			return err
		}
		if first || prior.Complete {
			return errors.New("pending intent was repeated")
		}
		other := claim
		other.ID[0]++
		_, _, err = BeginTransaction(tx, other)
		if !errors.Is(err, ErrUnresolved) {
			return errors.New("unresolved intent allowed a distinct effect")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reply := []byte("exact public result")
	if err := db.Modify(context.Background(), testLimits, func(tx database.WriteTransaction) error {
		return CompleteTransaction(tx, claim, reply)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openTestStore(t, path)
	defer db.Close()
	if err := db.View(context.Background(), testLimits, func(tx database.ReadTransaction) error {
		result, found, err := LookupTransaction(tx, claim.ID)
		if err != nil {
			return err
		}
		if !found || !result.Complete || result.Claim != claim || !bytes.Equal(result.Bytes, reply) {
			return errors.New("durable reply changed")
		}
		result.Bytes[0] ^= 1
		again, _, err := LookupTransaction(tx, claim.ID)
		if err != nil {
			return err
		}
		if !bytes.Equal(again.Bytes, reply) {
			return errors.New("caller mutated durable result")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		claim Claim
		reply []byte
		want  error
	}{
		{"same", claim, reply, nil},
		{"different-reply", claim, []byte("replacement"), ErrConflict},
		{"different-digest", Claim{Generation: 1, ID: claim.ID, Digest: [32]byte{3}, Kind: 1}, reply, ErrConflict},
		{"oversize", claim, make([]byte, maxResultBytes+1), ErrInvalid},
		{"empty", claim, nil, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := db.Modify(context.Background(), testLimits, func(tx database.WriteTransaction) error {
				return CompleteTransaction(tx, tc.claim, tc.reply)
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("complete: %v; expected %v", err, tc.want)
			}
		})
	}
}

func TestTransactionEffectRollback(t *testing.T) {
	for _, mode := range []string{"callback-error", "cancel", "ignored-storage-error"} {
		t.Run(mode, func(t *testing.T) {
			db := openTestStore(t, filepath.Join(t.TempDir(), "effects.db"))
			defer db.Close()
			initializeTestStore(t, db)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stopped := errors.New("caller aborted transaction")
			expected := stopped
			if mode == "cancel" {
				expected = context.Canceled
			}
			if mode == "ignored-storage-error" {
				expected = database.ErrRecordTooLarge
			}
			claim := testClaim()
			err := db.Modify(ctx, testLimits, func(tx database.WriteTransaction) error {
				if _, _, err := BeginTransaction(tx, claim); err != nil {
					return err
				}
				if err := CompleteTransaction(tx, claim, []byte("public result")); err != nil {
					return err
				}
				switch mode {
				case "cancel":
					cancel()
					return nil
				case "ignored-storage-error":
					// Deliberately ignored only to verify the transaction's commit safeguard.
					_ = tx.Set([]byte("meta"), []byte("large"), make([]byte, MaxPublicSnapshotBytes+1))
					return nil
				default:
					return stopped
				}
			})
			if !errors.Is(err, expected) {
				t.Fatalf("rollback cause: %v", err)
			}
			if err := db.View(context.Background(), testLimits, func(tx database.ReadTransaction) error {
				_, found, err := LookupTransaction(tx, claim.ID)
				if err != nil {
					return err
				}
				if found {
					return errors.New("aborted effect persisted")
				}
				pending, err := tx.Get([]byte("meta"), pendingKey)
				if err != nil {
					return err
				}
				if !bytes.Equal(pending, make([]byte, 8)) {
					return errors.New("aborted reservation persisted")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTransactionEffectCorruption(t *testing.T) {
	for _, mode := range []string{"missing-table", "bad-counter", "missing-counter", "bad-result"} {
		t.Run(mode, func(t *testing.T) {
			db := openTestStore(t, filepath.Join(t.TempDir(), "effects.db"))
			defer db.Close()
			claim := testClaim()
			if mode != "missing-table" {
				initializeTestStore(t, db)
			}
			if mode != "missing-table" {
				if err := db.Modify(context.Background(), testLimits, func(tx database.WriteTransaction) error {
					switch mode {
					case "bad-counter":
						return tx.Set([]byte("meta"), pendingKey, []byte{1})
					case "missing-counter":
						if _, _, err := BeginTransaction(tx, claim); err != nil {
							return err
						}
						return tx.Del([]byte("meta"), pendingKey)
					default:
						return tx.Set(bucketName, claim.ID[:], []byte{1})
					}
				}); err != nil {
					t.Fatal(err)
				}
			}
			err := db.Modify(context.Background(), testLimits, func(tx database.WriteTransaction) error {
				if mode == "missing-table" || mode == "bad-result" {
					_, _, err := LookupTransaction(tx, claim.ID)
					return err
				}
				return InitTransaction(tx)
			})
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("corrupt store accepted: %v", err)
			}
			if mode == "missing-table" && !errors.Is(err, database.ErrTableNotFound) {
				t.Fatalf("lost missing-table cause: %v", err)
			}
		})
	}
}

func TestTransactionEffectReadIsScoped(t *testing.T) {
	db := openTestStore(t, filepath.Join(t.TempDir(), "effects.db"))
	defer db.Close()
	initializeTestStore(t, db)
	claim := testClaim()
	if err := db.Modify(context.Background(), testLimits, func(tx database.WriteTransaction) error {
		if _, _, err := BeginTransaction(tx, claim); err != nil {
			return err
		}
		if err := CompleteTransaction(tx, claim, []byte("public result")); err != nil {
			return err
		}
		return tx.Set(bucketName, []byte("unrelated"), []byte("invalid unrelated record"))
	}); err != nil {
		t.Fatal(err)
	}
	// Opening or reading an already completed effect must not decode unrelated rows.
	initializeTestStore(t, db)
	if err := db.View(context.Background(), testLimits, func(tx database.ReadTransaction) error {
		result, found, err := LookupTransaction(tx, claim.ID)
		if err != nil {
			return err
		}
		if !found || !result.Complete {
			return errors.New("completed result unavailable")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
