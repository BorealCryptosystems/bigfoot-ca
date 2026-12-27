// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func openTrustOwner(t *testing.T, driver string) *authoritydb.DB {
	t.Helper()
	store, err := authoritydb.OpenForRole(&authoritydb.Config{
		Type: driver, DataSource: filepath.Join(t.TempDir(), "trust.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	if err := store.CreateTable(trustTable); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestTrustStoreHandleBoundary(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			config := openTrustOwner(t, driver)
			anchor := openTrustOwner(t, driver)
			var nilOwner *authoritydb.DB
			for name, invalid := range map[string]database.DB{
				"same-owner": config, "same-underlying": &authoritydb.DB{DB: config.DB},
				"nil": nil, "typed-nil": nilOwner, "empty-owner": &authoritydb.DB{},
			} {
				t.Run(name, func(t *testing.T) {
					if _, err := OpenWithDatabases(config, invalid, "ca/1", 1024); !errors.Is(err, ErrState) {
						t.Fatalf("invalid pair accepted: %v", err)
					}
					if _, err := config.Get(trustTable, trustIdentityKey); !database.IsErrNotFound(err) {
						t.Fatalf("refused pair wrote an identity: %v", err)
					}
				})
			}
			// Different Go wrapper types resolve to the same driver. The
			// borrowed store must keep using each original owner for operations.
			store, err := OpenWithDatabases(config, anchor.DB, "ca/1", 1024)
			if err != nil {
				t.Fatal(err)
			}
			first := []byte("policy:first")
			if err := store.Bootstrap(1, sha256.Sum256(first), first, validatePolicy); err != nil {
				t.Fatal(err)
			}
			old, err := config.Get(trustTable, trustPolicyKey)
			if err != nil {
				t.Fatal(err)
			}
			second := []byte("policy:second")
			if err := store.ApplyAuthenticated(2, second, validatePolicy); err != nil {
				t.Fatal(err)
			}
			if err := store.ApplyAuthenticated(1, first, validatePolicy); !errors.Is(err, ErrRollback) {
				t.Fatal("rollback accepted", err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			// Closing the borrowed view leaves the owners usable and roles intact.
			if _, err := OpenWithDatabases(anchor, config, "ca/1", 1024); !errors.Is(err, ErrState) {
				t.Fatal("swapped domain roles accepted", err)
			}
			if _, err := OpenWithDatabases(config, anchor, "foreign", 1024); !errors.Is(err, ErrState) {
				t.Fatal("foreign identity accepted", err)
			}
			store, err = OpenWithDatabases(config, anchor, "ca/1", 1024)
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := store.Snapshot()
			if err != nil || snapshot.Version != 2 || !bytes.Equal(snapshot.Payload, second) {
				t.Fatal("owner state not preserved", err)
			}
			if err := config.Set(trustTable, trustPolicyKey, old); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Snapshot(); !errors.Is(err, ErrState) {
				t.Fatal("single-domain restoration accepted", err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type closingTrustOwner struct {
	database.DB
	closed bool
	cause  error
}

func (o *closingTrustOwner) NoSQLDB() database.DB { return o.DB }

func (o *closingTrustOwner) GetBounded(bucket, key []byte, limit int) ([]byte, error) {
	return o.DB.(interface {
		GetBounded([]byte, []byte, int) ([]byte, error)
	}).GetBounded(bucket, key, limit)
}

func (o *closingTrustOwner) Close() error {
	o.closed = true
	return errors.Join(o.DB.Close(), o.cause)
}

func TestTrustStoreOwnedClosure(t *testing.T) {
	var owners [2]*closingTrustOwner
	for i := range owners {
		handle, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "trust.db"))
		if err != nil {
			t.Fatal(err)
		}
		owner := &closingTrustOwner{DB: handle, cause: errors.New("closure observation")}
		owners[i] = owner
		t.Cleanup(func() {
			if !owner.closed {
				if err := handle.Close(); err != nil {
					t.Error(err)
				}
			}
		})
		if err := handle.CreateTable(trustTable); err != nil {
			t.Fatal(err)
		}
	}
	store, err := OpenOwnedWithDatabases(owners[0], owners[1], "ca/1", 1024)
	if err != nil {
		t.Fatal(err)
	}
	err = store.Close()
	for _, owner := range owners {
		if !owner.closed || !errors.Is(err, owner.cause) {
			t.Fatal("owner closure or diagnostic lost", err)
		}
		if _, err := owner.DB.Get(trustTable, trustIdentityKey); err == nil {
			t.Fatal("owned handle remained open")
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal("closure repeated", err)
	}
}

func TestTrustStoreRejectsMixedWrappedDrivers(t *testing.T) {
	config := openTrustOwner(t, "bbolt")
	anchor := openTrustOwner(t, "badgerv1")
	store, err := OpenWithDatabases(config, anchor, "ca/1", 1024)
	if store != nil {
		if closeErr := store.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}
	if !errors.Is(err, ErrState) {
		t.Fatalf("different drivers hidden by identical owners accepted: %v", err)
	}
	for _, current := range []*authoritydb.DB{config, anchor} {
		if _, err := current.Get(trustTable, trustIdentityKey); !database.IsErrNotFound(err) {
			t.Fatalf("rejected pair modified a domain: %v", err)
		}
	}
}
