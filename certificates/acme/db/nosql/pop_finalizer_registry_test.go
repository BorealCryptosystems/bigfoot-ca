// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/smallstep/nosql"
)

func TestPoPFinalizerOwnerSurvivesConcurrentCalls(t *testing.T) {
	store, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "owners.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	db, err := New(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ConfigurePoP(1, 1, 32<<10); err != nil {
		t.Fatal(err)
	}
	if err := db.ReconcilePoP(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	const callers = 32
	var group sync.WaitGroup
	tokens := make(chan string, callers)
	for index := 0; index < callers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if token, err := db.BeginPoPFinalizer(context.Background(),
				"order"); err == nil {
				tokens <- token
			}
		}()
	}
	group.Wait()
	close(tokens)
	var owner string
	for token := range tokens {
		if owner != "" {
			t.Fatal("two finalizers acquired the same order")
		}
		owner = token
	}
	if owner == "" {
		t.Fatal("no finalizer acquired the order")
	}
	db.EndPoPFinalizer("order", "wrong-token")
	if _, err := db.BeginPoPFinalizer(context.Background(), "order"); err == nil {
		t.Fatal("a foreign token released the owner")
	}
	db.EndPoPFinalizer("order", owner)
	newOwner, err := db.BeginPoPFinalizer(context.Background(), "order")
	if err != nil || newOwner == owner {
		t.Fatalf("released order did not accept a new owner: %v", err)
	}
	db.EndPoPFinalizer("order", newOwner)
}
