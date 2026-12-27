// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func TestPoPSigningAccountBinding(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			store, err := storage.New(driver, filepath.Join(t.TempDir(), "pop.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			db, err := newMigratedACMEStore(t, store)
			if err != nil {
				t.Fatal(err)
			}
			testPoPSigningAccountBinding(t, db)
		})
	}
}

// Use a fresh database for each engine. The deliberately inconsistent
// identities and authorizations below are isolated to this test.
func TestSQLPoPSigningAccountBinding(t *testing.T) {
	runClassicSQLFinalization(t, testPoPSigningAccountBinding)
}

func testPoPSigningAccountBinding(t *testing.T, db *DB) {
	t.Helper()
	if db.sqlShared {
		if err := db.SetPoPSQLConflictRetries(2); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.ConfigurePoP(32, 2, 32<<10); err != nil {
		t.Fatal(err)
	}
	if err := db.ReconcilePoP(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	serial := 0
	for _, boundary := range []string{"reserve", "claim"} {
		cases := []string{"name-only", "foreign", "key", "generation", "shorter", "longer"}
		if db.accountKeyRollover {
			cases = append(cases, "rollover", "restored")
		}
		for _, scenario := range cases {
			serial++
			t.Run(boundary+"/"+scenario, func(t *testing.T) {
				state := readyPoPSigning(t, db, serial, false)
				if boundary == "claim" {
					if err := state.reserve(db); err != nil {
						t.Fatal(err)
					}
				}
				state.change(t, db, scenario)
				if boundary == "reserve" {
					if err := state.reserve(db); err == nil {
						t.Fatal("ineligible reservation succeeded")
					}
					if err := db.ensurePoPTraceAbsent(state.order.ID); err != nil {
						t.Fatal(err)
					}
					order, err := db.getPoPDBOrder(t.Context(), state.order.ID)
					if err != nil || order.Status != acme.StatusReady {
						t.Fatalf("rejected reservation changed the order: %v", err)
					}
					return
				}
				if err := state.claim(db); err == nil {
					t.Fatal("ineligible signing claim succeeded")
				}
				trace, err := db.readPoPTrace(state.order.ID)
				if err != nil || trace.Phase != popTraceReserved || trace.Engaged {
					t.Fatalf("rejected claim changed the reservation: %v", err)
				}
			})
		}
	}
	t.Run("fresh-proof-and-claimed-result", func(t *testing.T) {
		state := readyPoPSigning(t, db, serial+1, db.accountKeyRollover)
		if err := state.reserve(db); err != nil {
			t.Fatal(err)
		}
		if err := state.claim(db); err != nil {
			t.Fatal(err)
		}
		if db.accountKeyRollover {
			state.change(t, db, "rollover")
		} else {
			err := db.UpdateAccountKey(t.Context(), state.account.ID, state.account.Key, newPoPAccountKey(t))
			if !errors.Is(err, acme.ErrAccountKeyRolloverUnsupported) {
				t.Fatal("expected explicit rollover refusal")
			}
		}
		if err := state.claim(db); err == nil {
			t.Fatal("claim replay succeeded")
		}
		trace, err := db.readPoPTrace(state.order.ID)
		if err != nil || trace.Phase != popTraceEngaged || !trace.Engaged {
			t.Fatalf("existing signing claim was lost: %v", err)
		}
	})
	t.Run("lost-claim-response", func(t *testing.T) {
		state := readyPoPSigning(t, db, serial+3, false)
		if err := state.reserve(db); err != nil {
			t.Fatal(err)
		}
		store := db.db
		fault := &claimReplyLoss{transactionReportedAfterCommit: &transactionReportedAfterCommit{DB: store}}
		db.db = fault
		err := state.claim(db)
		db.db = store
		if err == nil || fault.commits != 1 {
			t.Fatalf("expected exactly one committed claim with lost reply, got %d commits", fault.commits)
		}
		order := state.order
		if err := db.AbortPoPOrder(state.ctx, state.account.ID, order.ProvisionerID, order.ID, state.token); err == nil {
			t.Fatal("abort accepted after a committed claim")
		}
		var problem *acme.Error
		if err := state.claim(db); !errors.As(err, &problem) || problem.StatusCode() != http.StatusForbidden ||
			problem.Type != "urn:ietf:params:acme:error:orderNotReady" {
			t.Fatalf("unexpected repeated claim result: %v", err)
		}
		trace, err := db.readPoPTrace(order.ID)
		if err != nil || trace.Phase != popTraceEngaged || !trace.Engaged {
			t.Fatalf("committed claim lost: %v", err)
		}
		current, err := db.GetOrder(state.ctx, order.ID)
		if err != nil || current.Status != acme.StatusProcessing || current.CertificateID != "" {
			t.Fatalf("order changed after lost reply: %v", err)
		}
	})
	t.Run("expired-before-write", func(t *testing.T) {
		state := readyPoPSigning(t, db, serial+2, false)
		if err := state.reserve(db); err != nil {
			t.Fatal(err)
		}
		db.accountMu.Lock()
		defer db.accountMu.Unlock()
		db.popMu.Lock()
		defer db.popMu.Unlock()
		if err := db.capturePoPSQLGeneration(); err != nil {
			t.Fatal(err)
		}
		defer db.clearPoPSQLGeneration()
		trace, err := db.readPoPTrace(state.order.ID)
		if err != nil {
			t.Fatal(err)
		}
		trace.Phase = popTraceEngaged
		trace.Engaged = true
		raw, err := json.Marshal(trace)
		if err != nil {
			t.Fatal(err)
		}
		tx := new(database.Tx)
		tx.Set(popTraceTable, []byte(state.order.ID), raw)
		err = db.updatePoPBeforeSigning(tx, time.Unix(1, 0))
		var problem *acme.Error
		if !errors.As(err, &problem) || problem.Type != acme.NewError(acme.ErrorOrderNotReadyType, "expired").Type {
			t.Fatalf("expected an expiry error: %v", err)
		}
		trace, err = db.readPoPTrace(state.order.ID)
		if err != nil || trace.Phase != popTraceReserved || trace.Engaged {
			t.Fatal("expired operation modified durable state")
		}
	})
}

// Preserve the real SQL clock: an error before Update is not a lost reply.
type claimReplyLoss struct {
	*transactionReportedAfterCommit
	commits int
}

func (f *claimReplyLoss) ServerNow(ctx context.Context) (time.Time, error) {
	clock, ok := f.DB.(database.ServerClock)
	if !ok {
		return time.Time{}, errors.New("test store does not provide SQL time")
	}
	return clock.ServerNow(ctx)
}

func (f *claimReplyLoss) Update(tx *database.Tx) error {
	return f.UpdateContext(context.Background(), tx)
}

func (f *claimReplyLoss) UpdateContext(ctx context.Context, tx *database.Tx) error {
	if err := f.DB.(database.ContextUpdater).UpdateContext(ctx, tx); err != nil {
		return err
	}
	f.commits++
	return errors.New("injected loss of signing claim reply after commit")
}

type signingAccountState struct {
	ctx     context.Context
	account *acme.Account
	order   *acme.Order
	token   string
}

func readyPoPSigning(t *testing.T, db *DB, serial int, rotated bool) signingAccountState {
	t.Helper()
	ctx := t.Context()
	account := &acme.Account{
		Status: acme.StatusValid, Key: newPoPAccountKey(t),
		ProvisionerID: "provisioner", ProvisionerName: "provisioner",
	}
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	if rotated {
		if err := db.UpdateAccountKey(ctx, account.ID, account.Key, newPoPAccountKey(t)); err != nil {
			t.Fatal(err)
		}
		current, err := db.GetAccount(ctx, account.ID)
		if err != nil || current.KeyGeneration != 1 {
			t.Fatalf("missing current key generation: %v", err)
		}
		account = current
	}
	order, auths, _ := prepareK04MaintenanceOrder(t, account.ID, time.Now().Add(time.Hour))
	order.PoP.AccountKeyID = poPKeyID(t, account.Key)
	order.PoP.AccountKeyGeneration = account.KeyGeneration
	proof := make([]byte, sha256.Size)
	proof[0] = 1
	if err := db.CreatePoPOrder(ctx, order, auths, sha256.Sum256(proof)); err != nil {
		t.Fatal(err)
	}
	response := *auths[0].Challenges[0]
	response.AuthorizationID = auths[0].ID
	response.Status = acme.StatusValid
	if err := db.UpdateChallenge(ctx, &response); err != nil {
		t.Fatal(err)
	}
	az := auths[1]
	if _, err := db.VerifyPoPChallenge(ctx, account, az.ID, az.Challenges[0].ID, proof); err != nil {
		t.Fatal(err)
	}
	token, err := db.BeginPoPFinalizer(ctx, order.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.EndPoPFinalizer(order.ID, token) })
	decision := testPoPDecision()
	decision.Serial = strconv.Itoa(serial)
	return signingAccountState{
		ctx:   casapi.WithKEMIssuanceDecision(ctx, decision),
		order: order, account: account, token: token,
	}
}

func (s signingAccountState) reserve(db *DB) error {
	_, err := db.ReservePoPOrder(s.ctx, s.account.ID, s.order.ProvisionerID, s.order.ID, s.token)
	return err
}

func (s signingAccountState) claim(db *DB) error {
	return db.ClaimPoPSigning(s.ctx, s.account.ID, s.order.ProvisionerID, s.order.ID, s.token)
}

func (s signingAccountState) change(t *testing.T, db *DB, scenario string) {
	t.Helper()
	store := func(table []byte, id string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.db.Set(table, []byte(id), raw); err != nil {
			t.Fatal(err)
		}
	}
	switch scenario {
	case "rollover", "restored":
		next := newPoPAccountKey(t)
		if err := db.UpdateAccountKey(s.ctx, s.account.ID, s.account.Key, next); err != nil {
			t.Fatal(err)
		}
		if scenario == "restored" {
			if err := db.UpdateAccountKey(s.ctx, s.account.ID, next, s.account.Key); err != nil {
				t.Fatal(err)
			}
		}
	case "shorter", "longer":
		az, err := db.getDBAuthz(s.ctx, s.order.AuthorizationIDs[0])
		if err != nil {
			t.Fatal(err)
		}
		delta := time.Minute
		if scenario == "shorter" {
			delta = -time.Minute
		}
		az.ExpiresAt = az.ExpiresAt.Add(delta)
		store(authzTable, az.ID, az)
	default:
		a, err := db.getDBAccount(s.ctx, s.account.ID)
		if err != nil {
			t.Fatal(err)
		}
		switch scenario {
		case "name-only":
			a.ProvisionerID = ""
		case "foreign":
			a.ProvisionerID = "other"
		case "key":
			a.Key = newPoPAccountKey(t)
		case "generation":
			a.KeyGeneration++
		default:
			t.Fatal("invalid account test scenario")
		}
		store(accountTable, a.ID, a)
	}
}
