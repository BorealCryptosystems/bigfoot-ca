// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// These hooks inject cancellation or a lost result around real storage calls.
// They do not substitute for the store's transaction or isolation behavior.
type eabContextProbe struct {
	storage.DB
	reads        int
	writes       int
	afterRead    func([]byte)
	beforeUpdate func()
	afterUpdate  func(error) error
}

func (p *eabContextProbe) GetBoundedContext(ctx context.Context, bucket, key []byte, limit int) ([]byte, error) {
	p.reads++
	value, err := p.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, bucket, key, limit)
	if p.afterRead != nil {
		p.afterRead(bucket)
	}
	return database.FinishContextRead(ctx, value, err)
}

func (p *eabContextProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	p.writes++
	if p.beforeUpdate != nil {
		p.beforeUpdate()
	}
	err := p.DB.(database.ContextUpdater).UpdateContext(ctx, tx)
	if p.afterUpdate != nil {
		err = p.afterUpdate(err)
	}
	return database.FinishContextUpdate(ctx, tx, err)
}

func TestEABContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := storage.New(driver, filepath.Join(t.TempDir(), "eab.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseEABContext(t, raw)
		})
	}
}

func TestEABContextShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			raw, err := storage.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated EAB store")
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error("cannot close isolated EAB store")
				}
			})
			exerciseEABContext(t, raw)
		})
	}
}

func exerciseEABContext(t *testing.T, raw storage.DB) {
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		owner := raw
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: raw}
		}
		t.Run(name, func(t *testing.T) {
			db, err := New(owner)
			if err != nil {
				t.Fatal(err)
			}
			provisioner := "eab-context-" + name
			create := func(reference string) *acme.ExternalAccountKey {
				t.Helper()
				key, err := db.CreateExternalAccountKey(t.Context(), provisioner, reference)
				if err != nil {
					t.Fatal(err)
				}
				return key
			}
			key := create("read-key")
			t.Run("reads", func(t *testing.T) {
				canceled, cancel := context.WithCancel(t.Context())
				cancel()
				expired, release := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				defer release()
				for _, ctx := range []context.Context{canceled, expired} {
					for _, reference := range []string{key.Reference, "missing-reference"} {
						got, err := db.GetExternalAccountKeyByReference(ctx, provisioner, reference)
						if got != nil || !errors.Is(err, ctx.Err()) || acme.IsErrNotFound(err) {
							t.Fatalf("reference cancellation lost: %v", err)
						}
					}
					got, cursor, err := db.GetExternalAccountKeys(ctx, provisioner, "", 32)
					if got != nil || cursor != "" || !errors.Is(err, ctx.Err()) {
						t.Fatalf("page cancellation lost: %v", err)
					}
					created, err := db.CreateExternalAccountKey(ctx, provisioner, "canceled-create")
					if created != nil || !errors.Is(err, ctx.Err()) {
						t.Fatalf("creation cancellation lost: %v", err)
					}
					if err := db.DeleteExternalAccountKey(ctx, provisioner, key.ID); !errors.Is(err, ctx.Err()) {
						t.Fatalf("deletion cancellation lost: %v", err)
					}
					account := newBoundAccountTestAccount(t, provisioner)
					if err := db.CreateAccountWithEAB(ctx, account, key); !errors.Is(err, ctx.Err()) || account.ID != "" {
						t.Fatalf("binding cancellation lost: %v", err)
					}
				}
				if got, err := db.GetExternalAccountKeyByReference(nil, provisioner, key.Reference); got != nil || err == nil {
					t.Fatal("nil reference context accepted")
				}
				if got, _, err := db.GetExternalAccountKeys(nil, provisioner, "", 32); got != nil || err == nil {
					t.Fatal("nil page context accepted")
				}
				for _, bucket := range [][]byte{externalAccountKeyIDsByProvisionerIDTable, externalAccountKeyTable} {
					ctx, cancel := context.WithCancel(t.Context())
					probe := &eabContextProbe{DB: owner, afterRead: func(read []byte) {
						if bytes.Equal(read, bucket) {
							cancel()
						}
					}}
					db.db = probe
					got, cursor, err := db.GetExternalAccountKeys(ctx, provisioner, "", 32)
					db.db = owner
					cancel()
					if got != nil || cursor != "" || !errors.Is(err, context.Canceled) || probe.writes != 0 {
						t.Fatalf("partial canceled page returned: %v", err)
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				probe := &eabContextProbe{DB: owner, afterRead: func([]byte) { cancel() }}
				db.db = probe
				_, err := db.GetExternalAccountKeyByReference(ctx, provisioner, "missing-reference")
				db.db = owner
				cancel()
				if !errors.Is(err, database.ErrNotFound) || !errors.Is(err, context.Canceled) || acme.IsErrNotFound(err) {
					t.Fatalf("absence hid cancellation: %v", err)
				}
			})
			for _, operation := range []string{"create", "bind", "delete"} {
				for _, outcome := range []string{"cancel-before", "cancel-after-success", "lost-result"} {
					t.Run(operation+"/"+outcome, func(t *testing.T) {
						reference := operation + "-" + outcome
						var candidate *acme.ExternalAccountKey
						if operation != "create" {
							candidate = create(reference)
						}
						account := newBoundAccountTestAccount(t, provisioner)
						ctx, cancel := context.WithCancel(t.Context())
						defer cancel()
						lost := errors.New("injected lost transaction result")
						probe := &eabContextProbe{DB: owner}
						if outcome == "cancel-before" {
							probe.beforeUpdate = cancel
						} else {
							probe.afterUpdate = func(err error) error {
								if err != nil {
									return err
								}
								cancel()
								if outcome == "lost-result" {
									return lost
								}
								return nil
							}
						}
						db.db = probe
						var err error
						switch operation {
						case "create":
							candidate, err = db.CreateExternalAccountKey(ctx, provisioner, reference)
						case "bind":
							err = db.CreateAccountWithEAB(ctx, account, candidate)
						case "delete":
							err = db.DeleteExternalAccountKey(ctx, provisioner, candidate.ID)
						}
						db.db = owner
						if probe.writes != 1 {
							t.Fatalf("transaction repeated: %d", probe.writes)
						}
						if outcome == "cancel-after-success" {
							if err != nil {
								t.Fatalf("successful commit masked: %v", err)
							}
						} else if !errors.Is(err, context.Canceled) {
							t.Fatalf("cancellation lost: %v", err)
						}
						if outcome == "lost-result" && !errors.Is(err, lost) {
							t.Fatalf("commit error lost: %v", err)
						}
						observed, readErr := db.GetExternalAccountKeyByReference(t.Context(), provisioner, reference)
						absent := (operation == "create" && outcome == "cancel-before") || (operation == "delete" && outcome != "cancel-before")
						if absent {
							if observed != nil || !acme.IsErrNotFound(readErr) {
								t.Fatalf("atomic absence not observed: %v", readErr)
							}
						} else {
							if readErr != nil || observed == nil {
								t.Fatalf("durable EAB missing: %v", readErr)
							}
							if operation == "bind" {
								bound := outcome != "cancel-before"
								if observed.AlreadyBound() != bound || (len(observed.HmacKey) == 0) != bound {
									t.Fatal("binding or key consumption differs")
								}
								if bound {
									keyID, err := acme.KeyToID(account.Key)
									if err != nil {
										t.Fatal(err)
									}
									t.Cleanup(func() {
										tx := new(database.Tx)
										tx.Del(accountTable, []byte(observed.AccountID))
										tx.Del(accountByKeyIDTable, []byte(keyID))
										if err := raw.Update(tx); err != nil {
											t.Error(err)
										}
									})
									indexed, err := db.GetExternalAccountKeyByAccountID(t.Context(), provisioner, observed.AccountID)
									if err != nil || indexed.ID != observed.ID {
										t.Fatalf("binding reverse index differs: %v", err)
									}
									storedAccount, err := db.GetAccount(t.Context(), observed.AccountID)
									if err != nil || storedAccount.ID != observed.AccountID {
										t.Fatalf("bound account missing: %v", err)
									}
								}
								if (account.ID != "") != (outcome == "cancel-after-success") {
									t.Fatal("caller received an unconfirmed account identity")
								}
							}
							if err := db.DeleteExternalAccountKey(t.Context(), provisioner, observed.ID); err != nil {
								t.Fatal(err)
							}
						}
					})
				}
			}
			t.Run("missing-capability", func(t *testing.T) {
				db.db = contextlessStore{owner}
				defer func() { db.db = owner }()
				if _, err := db.CreateExternalAccountKey(t.Context(), provisioner, "unsupported"); !errors.Is(err, database.ErrOpNotSupported) {
					t.Fatalf("missing capability bypassed: %v", err)
				}
			})
			if err := db.DeleteExternalAccountKey(t.Context(), provisioner, key.ID); err != nil {
				t.Fatal(err)
			}
			listed, cursor, err := db.GetExternalAccountKeys(t.Context(), provisioner, "", 32)
			if err != nil || len(listed) != 0 || cursor != "" {
				t.Fatalf("index retained deleted keys: %v", err)
			}
			if err := raw.Del(externalAccountKeyIDsByProvisionerIDTable, []byte(provisioner)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
