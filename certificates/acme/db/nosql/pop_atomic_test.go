// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type popFaultDB struct {
	nosql.DB
	mode string
}

func (f *popFaultDB) GetBounded(bucket, key []byte,
	maxValueBytes int,
) ([]byte, error) {
	return f.DB.(boundedPointGetter).GetBounded(bucket, key,
		maxValueBytes)
}

func (f *popFaultDB) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	return f.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
}

func (f *popFaultDB) Update(tx *database.Tx) error {
	return f.UpdateContext(context.Background(), tx)
}

func (f *popFaultDB) UpdateContext(ctx context.Context, tx *database.Tx) error {
	switch f.mode {
	case "before":
		return errors.New("injected pre-commit failure")
	case "too-big":
		return errors.New("injected ErrTxnTooBig before commit")
	case "after":
		if err := f.DB.(database.ContextUpdater).UpdateContext(ctx, tx); err != nil {
			return err
		}
		return errors.New("injected post-commit failure")
	case "partial":
		if err := f.DB.Set(tx.Operations[0].Bucket,
			tx.Operations[0].Key, tx.Operations[0].Value); err != nil {
			return err
		}
		return errors.New("injected inconsistent failure")
	default:
		return f.DB.(database.ContextUpdater).UpdateContext(ctx, tx)
	}
}

func TestPoPTransactionErrorReadback(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, mode := range []string{"before", "after", "partial"} {
			t.Run(driver+"/"+mode, func(t *testing.T) {
				base, err := nosql.New(driver,
					filepath.Join(t.TempDir(), "fault.db"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = base.Close() })
				table := []byte("pop_fault")
				if err := base.CreateTable(table); err != nil {
					t.Fatal(err)
				}
				wrapper := &popFaultDB{DB: base, mode: mode}
				store := &DB{db: wrapper, popReady: true}
				tx := new(database.Tx)
				tx.Set(table, []byte("a"), []byte("one"))
				tx.Set(table, []byte("b"), []byte("two"))
				if err := store.updatePoPAtomic(tx); err == nil {
					t.Fatal("injected error was ignored")
				}
				a, aErr := base.Get(table, []byte("a"))
				b, bErr := base.Get(table, []byte("b"))
				switch mode {
				case "before":
					if aErr == nil || bErr == nil || !store.popReady {
						t.Fatal("pre-commit error changed or disabled a consistent state")
					}
				case "after":
					if aErr != nil || bErr != nil || string(a) != "one" ||
						string(b) != "two" || !store.popReady {
						t.Fatal("post-commit error lost a consistent state")
					}
				case "partial":
					if aErr != nil || bErr == nil || store.popReady {
						t.Fatal("mixed state did not close the PoP gate")
					}
				}
			})
		}
	}
}

func TestPoPTransactionReadbackBudgetRefusesBeforeMutation(t *testing.T) {
	base, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "budget.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	table := []byte("pop_budget")
	if err := base.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	store := &DB{db: base, popReady: true}
	value := bytes.Repeat([]byte("x"), database.MaxBoundedGetValueBytes)
	tx := new(database.Tx)
	for index := 0; index < 9; index++ {
		tx.Set(table, []byte{byte('a' + index)}, value)
	}
	if err := store.updatePoPAtomic(tx); err == nil {
		t.Fatal("transaction above aggregate budget accepted")
	}
	if _, err := base.Get(table, []byte("a")); !nosql.IsErrNotFound(err) {
		t.Fatalf("budget refusal mutated store: %v", err)
	}
	if !store.popReady {
		t.Fatal("pre-commit budget refusal closed a consistent PoP gate")
	}
}
