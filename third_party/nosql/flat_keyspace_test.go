// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func flatFiles(t *testing.T, dir string) map[string][32]byte {
	t.Helper()
	files := make(map[string][32]byte)
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		sum := sha256.New()
		_, copyErr := io.Copy(sum, file)
		closeErr := file.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			return err
		}
		name, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files[name] = [32]byte(sum.Sum(nil))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestFlatKeyspaceTransactions(t *testing.T) {
	for _, driver := range []string{"badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "flat")
			table := []byte("records")
			settings := database.FlatKeyspaceOptions{Table: bytes.Clone(table)}
			store, err := nosql.OpenFlatKeyspace(driver, dir, settings)
			if errors.Is(err, database.ErrOpNotSupported) {
				t.Run("omitted-driver-refuses", func(t *testing.T) {
					if store != nil {
						t.Fatal("omitted driver exposed a store")
					}
					if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("omitted driver touched disk")
					}
				})
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			current := store
			t.Cleanup(func() {
				if current != nil {
					if err := current.Close(); err != nil {
						t.Error(err)
					}
				}
			})
			settings.Table[0] = 'X'
			limits := database.TransactionLimits{
				MaxKeyBytes:   32,
				MaxValueBytes: 64,
			}
			ctx := t.Context()
			var escaped database.WriteTransaction
			t.Run("commit-copy-and-scan", func(t *testing.T) {
				err := store.Modify(ctx, limits, func(tx database.WriteTransaction) error {
					escaped = tx
					exists, err := tx.TableExists(table)
					if err != nil || !exists {
						return fmt.Errorf("configured table unavailable: %w", err)
					}
					if err := tx.CreateTable(table); err != nil {
						return err
					}
					if _, err := tx.Get(table, []byte("missing")); !errors.Is(err, database.ErrNotFound) {
						return fmt.Errorf("missing key: %v", err)
					}
					key, value := []byte("a"), []byte("original")
					if err := tx.Set(table, key, value); err != nil {
						return err
					}
					key[0], value[0] = 'X', 'X'
					if err := tx.Set(table, []byte("aa"), []byte("second")); err != nil {
						return err
					}
					if err := tx.Set(table, []byte("b"), []byte{}); err != nil {
						return err
					}
					return tx.Del(table, []byte("missing"))
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := escaped.Get(table, []byte("a")); !errors.Is(err, database.ErrTransactionClosed) {
					t.Fatal("escaped transaction remained usable")
				}
				err = store.View(ctx, limits, func(tx database.ReadTransaction) error {
					value, err := tx.Get(table, []byte("a"))
					if err != nil || string(value) != "original" {
						return fmt.Errorf("write bytes were borrowed: %v", err)
					}
					value[0] = 'X'
					again, err := tx.Get(table, []byte("a"))
					if err != nil || string(again) != "original" {
						return fmt.Errorf("read bytes were borrowed: %v", err)
					}
					empty, err := tx.Get(table, []byte("b"))
					if err != nil || empty == nil || len(empty) != 0 {
						return fmt.Errorf("empty value confused with absence: %v", err)
					}
					var seen []string
					err = tx.Scan(table, database.ScanOptions{
						Start: []byte("aa"),
						Limit: 2,
					}, func(key, value []byte) (bool, error) {
						seen = append(seen, string(key))
						key[0] = 'X'
						if len(value) > 0 {
							value[0] = 'X'
						}
						return true, nil
					})
					if err != nil || !reflect.DeepEqual(seen, []string{"aa", "b"}) {
						return fmt.Errorf("bounded scan: %v %v", seen, err)
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			})
			t.Run("refusals-rollback-and-cancellation", func(t *testing.T) {
				refusal := errors.New("caller refused")
				err := store.Modify(ctx, limits, func(tx database.WriteTransaction) error {
					if err := tx.Set(table, []byte("rollback"), []byte("pending")); err != nil {
						return err
					}
					return refusal
				})
				if !errors.Is(err, refusal) {
					t.Fatal("callback diagnostic lost")
				}
				for _, bad := range []struct {
					name      string
					operation func(database.WriteTransaction) error
					want      error
				}{
					{
						name: "foreign-table",
						operation: func(tx database.WriteTransaction) error {
							return tx.Set([]byte("foreign"), []byte("a"), nil)
						},
						want: database.ErrTableNotFound,
					},
					{
						name: "new-table",
						operation: func(tx database.WriteTransaction) error {
							return tx.CreateTable([]byte("foreign"))
						},
						want: database.ErrOpNotSupported,
					},
					{
						name: "large-key",
						operation: func(tx database.WriteTransaction) error {
							return tx.Set(table, bytes.Repeat([]byte("x"), 33), nil)
						},
						want: database.ErrInvalidTransaction,
					},
					{
						name: "large-value",
						operation: func(tx database.WriteTransaction) error {
							return tx.Set(table, []byte("a"), make([]byte, 65))
						},
						want: database.ErrRecordTooLarge,
					},
				} {
					t.Run(bad.name, func(t *testing.T) {
						err := store.Modify(ctx, limits, func(tx database.WriteTransaction) error {
							if err := tx.Set(table, []byte("rollback"), []byte("pending")); err != nil {
								return err
							}
							if err := bad.operation(tx); !errors.Is(err, bad.want) {
								return fmt.Errorf("unexpected refusal: %v", err)
							}
							return nil
						})
						if !errors.Is(err, bad.want) {
							t.Fatal("ignored storage error committed")
						}
					})
				}
				canceled, cancel := context.WithCancel(ctx)
				err = store.Modify(canceled, limits, func(tx database.WriteTransaction) error {
					if err := tx.Set(table, []byte("rollback"), []byte("pending")); err != nil {
						return err
					}
					cancel()
					return nil
				})
				cancel()
				if !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation lost")
				}
				called := false
				err = store.Modify(canceled, limits, func(database.WriteTransaction) error {
					called = true
					return nil
				})
				if !errors.Is(err, context.Canceled) || called {
					t.Fatal("canceled callback ran")
				}
				err = store.Modify(ctx, limits, func(tx database.WriteTransaction) error {
					if err := tx.Set(table, []byte("rollback"), []byte("pending")); err != nil {
						return err
					}
					if err := tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) { return false, refusal }); !errors.Is(err, refusal) {
						return fmt.Errorf("visitor error: %v", err)
					}
					return nil
				})
				if !errors.Is(err, refusal) {
					t.Fatal("ignored visitor failure committed")
				}
				err = store.View(ctx, limits, func(tx database.ReadTransaction) error {
					_, err := tx.Get(table, []byte("rollback"))
					if !errors.Is(err, database.ErrNotFound) {
						return fmt.Errorf("refused write persisted: %v", err)
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
				err = store.View(ctx, limits, func(tx database.ReadTransaction) error {
					writer := tx.(database.WriteTransaction)
					if err := writer.Set(table, []byte("a"), nil); !errors.Is(err, database.ErrTransactionReadOnly) {
						return fmt.Errorf("read-only write: %v", err)
					}
					return nil
				})
				if !errors.Is(err, database.ErrTransactionReadOnly) {
					t.Fatal("read-only violation was ignored")
				}
				err = store.View(ctx, limits, func(tx database.ReadTransaction) error {
					return tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
						_, err := tx.Get(table, []byte("a"))
						if !errors.Is(err, database.ErrInvalidTransaction) {
							return false, fmt.Errorf("reentrant read: %v", err)
						}
						return false, nil
					})
				})
				if !errors.Is(err, database.ErrInvalidTransaction) {
					t.Fatal("reentrant scan was accepted")
				}
			})
			t.Run("conflicting-snapshots-no-retry", func(t *testing.T) {
				if err := store.Modify(ctx, limits, func(tx database.WriteTransaction) error { return tx.Set(table, []byte("race"), []byte("original")) }); err != nil {
					t.Fatal(err)
				}
				ready := make(chan struct{}, 2)
				release := make(chan struct{})
				results := make(chan error, 2)
				var calls atomic.Int32
				var group sync.WaitGroup
				for i := range 2 {
					group.Go(func() {
						results <- store.Modify(ctx, limits, func(tx database.WriteTransaction) error {
							calls.Add(1)
							_, err := tx.Get(table, []byte("race"))
							ready <- struct{}{}
							<-release
							if err != nil {
								return err
							}
							if err := tx.Set(table, []byte("race"), []byte{byte('0' + i)}); err != nil {
								return err
							}
							return tx.Set(table, []byte(fmt.Sprintf("side-%d", i)), []byte("committed"))
						})
					})
				}
				<-ready
				<-ready
				close(release)
				group.Wait()
				close(results)
				commits, conflicts := 0, 0
				for err := range results {
					switch {
					case err == nil:
						commits++
					case errors.Is(err, database.ErrTransactionConflict):
						conflicts++
					default:
						t.Fatal(err)
					}
				}
				if commits != 1 || conflicts != 1 || calls.Load() != 2 {
					t.Fatal("conflict repeated callback or lost atomicity")
				}
				err := store.View(ctx, limits, func(tx database.ReadTransaction) error {
					winner, err := tx.Get(table, []byte("race"))
					if err != nil || len(winner) != 1 {
						return fmt.Errorf("winner missing: %v", err)
					}
					for i := range 2 {
						_, err := tx.Get(table, []byte(fmt.Sprintf("side-%d", i)))
						if winner[0] == byte('0'+i) && err != nil || winner[0] != byte('0'+i) && !errors.Is(err, database.ErrNotFound) {
							return errors.New("partial write from losing snapshot")
						}
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			})
			t.Run("readonly-reopen-and-layout-refusal", func(t *testing.T) {
				if err := current.Close(); err != nil {
					t.Fatal(err)
				}
				current = nil
				before := flatFiles(t, dir)
				unlock := lockFlatInspection(t, filepath.Join(filepath.Dir(dir), "inspection.lock"))
				defer unlock()
				opened, err := nosql.OpenFlatKeyspace(driver, dir, database.FlatKeyspaceOptions{
					Table: table, ExistingOnly: true, ReadOnly: true, BorrowedReadLock: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				current = opened
				if err := current.View(ctx, limits, func(tx database.ReadTransaction) error {
					value, err := tx.Get(table, []byte("a"))
					if err != nil || string(value) != "original" {
						return fmt.Errorf("reopen lost value: %v", err)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				called := false
				if err := current.Modify(ctx, limits, func(database.WriteTransaction) error {
					called = true
					return nil
				}); !errors.Is(err, database.ErrTransactionReadOnly) || called {
					t.Fatal("read-only open allowed writer")
				}
				if err := current.Close(); err != nil {
					t.Fatal(err)
				}
				current = nil
				if after := flatFiles(t, dir); !reflect.DeepEqual(before, after) {
					t.Fatal("read-only inspection changed physical files")
				}
				manifest, err := os.OpenFile(filepath.Join(dir, "MANIFEST"), os.O_WRONLY|os.O_APPEND, 0600)
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := manifest.Write([]byte{0xff})
				if err := errors.Join(writeErr, manifest.Close()); err != nil {
					t.Fatal(err)
				}
				damaged := flatFiles(t, dir)
				rejected, err := nosql.OpenFlatKeyspace(driver, dir, database.FlatKeyspaceOptions{
					Table:        table,
					ExistingOnly: true,
				})
				if err == nil || rejected != nil {
					t.Fatal("damaged manifest accepted")
				}
				if after := flatFiles(t, dir); !reflect.DeepEqual(damaged, after) {
					t.Fatal("refused layout was modified")
				}
			})
		})
	}
}

func TestFlatKeyspaceRefusesInvalidOptions(t *testing.T) {
	for _, settings := range []database.FlatKeyspaceOptions{
		{},
		{Table: make([]byte, 256)},
		{
			Table:            []byte("records"),
			BorrowedReadLock: true,
		},
	} {
		dir := filepath.Join(t.TempDir(), "invalid")
		store, err := nosql.OpenFlatKeyspace("badgerv2", dir, settings)
		if !errors.Is(err, database.ErrInvalidTransaction) || store != nil {
			t.Fatal("invalid flat options accepted")
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid open wrote files")
		}
	}
	for _, driver := range []string{"bbolt", "mysql", "postgresql", "unknown"} {
		store, err := nosql.OpenFlatKeyspace(driver, t.TempDir(), database.FlatKeyspaceOptions{Table: []byte("records")})
		if !errors.Is(err, database.ErrOpNotSupported) || store != nil {
			t.Fatal("unsupported layout fell back to another store")
		}
	}
}
