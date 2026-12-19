// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

func TestPoPNameAuthorizationKeyHasFixedLength(t *testing.T) {
	now := time.Now().UTC()
	first := &dbAuthz{
		ID: "a", AccountID: "account",
		Identifier: acme.Identifier{Type: acme.DNS, Value: "example.test"},
		ExpiresAt:  now,
	}
	second := *first
	second.ID = "longer-authorization-id"
	shortKey, err := popNameAuthorizationKey(first)
	if err != nil {
		t.Fatal(err)
	}
	longKey, err := popNameAuthorizationKey(&second)
	if err != nil {
		t.Fatal(err)
	}
	if len(shortKey) != len(longKey) ||
		len(shortKey) != sha256.Size+12+1+popNameIndexIDBytes ||
		bytes.Equal(shortKey, longKey) {
		t.Fatalf("name index keys are not fixed and distinct: %d, %d",
			len(shortKey), len(longKey))
	}
}

func TestPoPNameAuthorizationIndexOnRealStores(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			name := acme.Identifier{Type: acme.DNS, Value: "Example.TEST"}
			authorization := &acme.Authorization{
				AccountID: "account", Identifier: name,
				Status:    acme.StatusPending,
				ExpiresAt: time.Now().Add(time.Hour),
			}
			if err := db.CreateAuthorization(ctx, authorization); err != nil {
				t.Fatal(err)
			}
			valid, err := db.HasValidPoPNameAuthorization(ctx,
				"account", name, false)
			if err != nil || valid {
				t.Fatalf("pending authorization was accepted: %v", err)
			}
			authorization.Status = acme.StatusValid
			if err := db.UpdateValidatedAuthorization(ctx, authorization); err != nil {
				t.Fatal(err)
			}
			valid, err = db.HasValidPoPNameAuthorization(ctx,
				"account", acme.Identifier{Type: acme.DNS,
					Value: "example.test"}, false)
			if err != nil || !valid {
				t.Fatalf("valid authorization was not indexed: %v", err)
			}
			valid, err = db.HasValidPoPNameAuthorization(ctx,
				"foreign", name, false)
			if err != nil || valid {
				t.Fatalf("foreign account used authorization: %v", err)
			}
			authorization.Status = acme.StatusInvalid
			if err := db.UpdateAuthorization(ctx, authorization); err != nil {
				t.Fatal(err)
			}
			valid, err = db.HasValidPoPNameAuthorization(ctx,
				"account", name, false)
			if err != nil || valid {
				t.Fatalf("invalid authorization was accepted: %v", err)
			}
			if err := db.ConfigurePoP(1, 1, 32<<10); err != nil {
				t.Fatal(err)
			}
			popName := &dbAuthz{
				ID: "pop-name", AccountID: "pop-account",
				ChallengeIDs: []string{},
				Identifier: acme.Identifier{Type: acme.DNS,
					Value: "pop.example.test"},
				Status:    acme.StatusPending,
				ExpiresAt: time.Now().Add(time.Hour),
			}
			encoded, err := json.Marshal(popName)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Set(authzTable, []byte(popName.ID), encoded); err != nil {
				t.Fatal(err)
			}
			popName.Status = acme.StatusValid
			db.popMu.Lock()
			err = db.commitPoPTransition(0, nil, popName, nil, false)
			db.popMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			valid, err = db.HasValidPoPNameAuthorization(ctx,
				"pop-account", popName.Identifier, false)
			if err != nil || !valid {
				t.Fatalf("PoP authorization transition was not indexed: %v", err)
			}
			cases := []struct {
				name       string
				identifier acme.Identifier
				wildcard   bool
				expires    time.Time
			}{
				{"expired", acme.Identifier{Type: acme.DNS,
					Value: "expired.example.test"}, false, time.Now().Add(-time.Minute)},
				{"wildcard", acme.Identifier{Type: acme.DNS,
					Value: "wild.example.test"}, true, time.Now().Add(time.Hour)},
				{"ip", acme.Identifier{Type: acme.IP,
					Value: "127.0.0.1"}, false, time.Now().Add(time.Hour)},
			}
			for _, item := range cases {
				authz := &acme.Authorization{
					AccountID: "account", Identifier: item.identifier,
					Wildcard: item.wildcard, Status: acme.StatusValid,
					ExpiresAt: item.expires,
				}
				if err := db.CreateAuthorization(ctx, authz); err != nil {
					t.Fatalf("%s: %v", item.name, err)
				}
			}
			valid, err = db.HasValidPoPNameAuthorization(ctx, "account",
				cases[0].identifier, false)
			if err != nil || valid {
				t.Fatalf("expired authorization was accepted: %v", err)
			}
			valid, err = db.HasValidPoPNameAuthorization(ctx, "account",
				acme.Identifier{Type: acme.DNS, Value: "*.wild.example.test"}, true)
			if err != nil || !valid {
				t.Fatalf("wildcard authorization was not found: %v", err)
			}
			valid, err = db.HasValidPoPNameAuthorization(ctx, "account",
				cases[1].identifier, false)
			if err != nil || valid {
				t.Fatalf("wildcard authorization became non-wildcard: %v", err)
			}
			valid, err = db.HasValidPoPNameAuthorization(ctx, "account",
				cases[2].identifier, false)
			if err != nil || !valid {
				t.Fatalf("IP authorization was not found: %v", err)
			}
			if _, err := db.HasValidPoPNameAuthorization(ctx, "account",
				cases[2].identifier, true); err == nil {
				t.Fatal("wildcard IP authorization was accepted")
			}
			corruptName := acme.Identifier{Type: acme.DNS,
				Value: "corrupt.example.test"}
			key, err := popNameAuthorizationKey(&dbAuthz{
				ID: "corrupt-index", AccountID: "account",
				Identifier: corruptName, ExpiresAt: time.Now().Add(time.Hour),
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range [][]byte{
				{}, bytes.Repeat([]byte("x"), 129), []byte("missing-id"),
				[]byte(popName.ID),
			} {
				if err := store.Set(popAuthzNameIndexTable, key, value); err != nil {
					t.Fatal(err)
				}
				if _, err := db.HasValidPoPNameAuthorization(ctx,
					"account", corruptName, false); err == nil {
					t.Fatalf("malformed name index value of length %d was accepted",
						len(value))
				}
			}
			long := &acme.Authorization{
				AccountID: "account", Status: acme.StatusValid,
				Identifier: acme.Identifier{Type: acme.DNS,
					Value: "best.example.test"},
				ExpiresAt: time.Now().Add(4 * time.Hour),
			}
			short := &acme.Authorization{
				AccountID: "account", Status: acme.StatusValid,
				Identifier: long.Identifier,
				ExpiresAt:  time.Now().Add(2 * time.Hour),
			}
			if err := db.CreateAuthorization(ctx, long); err != nil {
				t.Fatal(err)
			}
			if err := db.CreateAuthorization(ctx, short); err != nil {
				t.Fatal(err)
			}
			bestKey, err := popNameAuthorizationKey(&dbAuthz{
				ID: long.ID, AccountID: long.AccountID,
				Identifier: long.Identifier, ExpiresAt: long.ExpiresAt,
			})
			if err != nil {
				t.Fatal(err)
			}
			bestID, err := store.Get(popAuthzNameIndexTable, bestKey)
			if err != nil || string(bestID) != long.ID {
				t.Fatalf("name index did not retain the latest expiry: %v", err)
			}
			long.Status = acme.StatusInvalid
			if err := db.UpdateAuthorization(ctx, long); err != nil {
				t.Fatal(err)
			}
			replacement := &acme.Authorization{
				AccountID: "account", Status: acme.StatusValid,
				Identifier: long.Identifier,
				ExpiresAt:  time.Now().Add(time.Hour),
			}
			if err := db.CreateAuthorization(ctx, replacement); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Get(popAuthzNameIndexTable, bestKey); !nosql.IsErrNotFound(err) {
				t.Fatalf("invalid indexed authorization remained: %v", err)
			}
			prefix, err := popNamePrefix("account", long.Identifier, false)
			if err != nil {
				t.Fatal(err)
			}
			lowerBound := make([]byte, len(prefix)+12+1+popNameIndexIDBytes)
			copy(lowerBound, prefix)
			page, err := db.db.(boundedStorePager).ListPage(popAuthzNameIndexTable, lowerBound, 1, 128)
			if err != nil || len(page) != 1 || string(page[0].Value) != short.ID {
				t.Fatalf("latest remaining authorization was not selected: %v, %v", page, err)
			}
		})
	}
}

func TestPoPNameAuthorizationIndexConcurrent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := nosql.New(driver, filepath.Join(t.TempDir(), "acme.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			identifier := acme.Identifier{Type: acme.DNS,
				Value: "concurrent.example.test"}
			baseExpiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
			var longestID string
			var group sync.WaitGroup
			type result struct {
				id    string
				index int
				err   error
			}
			results := make(chan result, 8)
			for index := 1; index <= 8; index++ {
				group.Add(1)
				go func(index int) {
					defer group.Done()
					authorization := &acme.Authorization{
						AccountID: "account", Identifier: identifier,
						Status:    acme.StatusValid,
						ExpiresAt: baseExpiry.Add(time.Duration(index) * time.Hour),
					}
					err := db.CreateAuthorization(context.Background(), authorization)
					results <- result{
						id: authorization.ID, index: index,
						err: err,
					}
				}(index)
			}
			group.Wait()
			close(results)
			for item := range results {
				if item.err != nil {
					t.Fatal(item.err)
				}
				if item.index == 8 {
					longestID = item.id
				}
			}
			key, err := popNamePrefix("account", identifier, false)
			if err != nil {
				t.Fatal(err)
			}
			lowerBound := make([]byte, len(key)+12+1+popNameIndexIDBytes)
			copy(lowerBound, key)
			page, err := db.db.(boundedStorePager).ListPage(popAuthzNameIndexTable, lowerBound, 1, 128)
			if err != nil {
				t.Fatal(err)
			}
			if len(page) != 1 || string(page[0].Value) != longestID {
				t.Fatalf("concurrent writes selected %v, want longest authorization %q",
					page, longestID)
			}
		})
	}
}
