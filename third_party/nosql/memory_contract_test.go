//go:build nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestAtomicContractMemory(t *testing.T) { runAtomicContract(t, "memory", "") }
func TestMemoryIsolationAndLifetime(t *testing.T) {
	a, err := nosql.New("memory", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := nosql.New("memory", "")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	table := []byte("records")
	if err := a.CreateTable(table); err != nil {
		t.Fatal(err)
	}
	if err := a.Set(table, []byte("key"), []byte("value")); err != nil {
		t.Fatal(err)
	}
	if err := b.(database.AtomicStore).View(t.Context(), contractLimits, func(tx database.ReadTransaction) error {
		ok, err := tx.TableExists(table)
		if ok {
			t.Fatal("shared state")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Get(table, []byte("key")); !errors.Is(err, database.ErrTransactionClosed) {
		t.Fatal(err)
	}
	if err := a.Open(""); err == nil {
		t.Fatal("closed owner reopened")
	}
}
func TestMemoryConcurrentIncrementAndCancellation(t *testing.T) {
	db, s, table := contractStore(t, "memory", "")
	if err := db.Set(table, []byte("counter"), []byte{0}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errorsOut := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errorsOut <- s.Modify(t.Context(), contractLimits, func(tx database.WriteTransaction) error {
				v, err := tx.Get(table, []byte("counter"))
				if err != nil {
					return err
				}
				v[0]++
				return tx.Set(table, []byte("counter"), v)
			})
		}()
	}
	wg.Wait()
	close(errorsOut)
	for err := range errorsOut {
		if err != nil {
			t.Fatal(err)
		}
	}
	v, err := db.Get(table, []byte("counter"))
	if err != nil || v[0] != 16 {
		t.Fatalf("lost write %v", err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		finished <- s.Modify(t.Context(), contractLimits, func(database.WriteTransaction) error { close(entered); <-release; return nil })
	}()
	<-entered
	c, cancel := context.WithCancel(t.Context())
	cancel()
	called := false
	err = s.View(c, contractLimits, func(database.ReadTransaction) error { called = true; return nil })
	close(release)
	if !errors.Is(err, context.Canceled) || called {
		t.Fatal("cancelled queue entered callback")
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

func TestMemoryDriverBinding(t *testing.T) {
	first, err := nosql.New("memory", "")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := nosql.New("memory", "")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := nosql.ValidateDriverHandle("memory", first); err != nil {
		t.Fatal(err)
	}
	if err := nosql.ValidateDistinctSameDriverHandles(first, second); err != nil {
		t.Fatal(err)
	}
	if err := nosql.ValidateDistinctSameDriverHandles(first, first); err == nil {
		t.Fatal("same handle admitted")
	}
	for _, driver := range []string{"bbolt", "postgresql", "mysql", "badgerv1", "badgerv2"} {
		if err := nosql.ValidateDriverHandle(driver, first); err == nil {
			t.Fatal("memory mistaken for persistent driver")
		}
	}
}

func TestMemoryLegacyAtomicOperations(t *testing.T) {
	db, _, table := contractStore(t, "memory", "")
	key := []byte("key")
	got, swapped, err := db.CmpAndSwap(table, key, nil, []byte("first"))
	if err != nil || !swapped || string(got) != "first" {
		t.Fatal("insert CAS contract", err)
	}
	got[0] = 0
	got, swapped, err = db.CmpAndSwap(table, key, []byte("wrong"), []byte("second"))
	if err != nil || swapped || string(got) != "first" {
		t.Fatal("comparison mismatch", err)
	}
	tx := &database.Tx{}
	tx.Cas(table, key, []byte("second"))
	tx.Operations[0].CmpValue = []byte("first")
	tx.Get(table, key)
	if err := db.Update(tx); err != nil {
		t.Fatal(err)
	}
	if !tx.Operations[0].Swapped || string(tx.Operations[0].Result) != "second" || string(tx.Operations[1].Result) != "second" {
		t.Fatal("batch CAS result")
	}
	fail := &database.Tx{}
	fail.Set(table, key, []byte("discard"))
	fail.Cmp(table, []byte("absent"), []byte("required"))
	if err := db.Update(fail); !errors.Is(err, database.ErrCompareFailed) {
		t.Fatal("batch comparison", err)
	}
	got, err = db.Get(table, key)
	if err != nil || string(got) != "second" {
		t.Fatal("batch did not roll back", err)
	}
	tx = &database.Tx{}
	tx.Cmp(table, []byte("absent"), nil)
	tx.Set(table, []byte("absent"), []byte{})
	if err := db.Update(tx); err != nil {
		t.Fatal(err)
	}
	if _, swapped, err := db.CmpAndSwap(table, []byte("absent"), nil, []byte("bad")); err != nil || swapped {
		t.Fatal("empty treated as absent", err)
	}
	entries, err := db.List(table)
	if err != nil || len(entries) != 2 {
		t.Fatal("list", err)
	}
	if err := db.DeleteTable(table); err != nil {
		t.Fatal(err)
	}
	if _, err := db.List(table); !errors.Is(err, database.ErrTableNotFound) {
		t.Fatal("deleted table", err)
	}
}
