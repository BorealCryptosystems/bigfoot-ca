// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/linkedca"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func exerciseAdminRecordWrites(t *testing.T, owner storage.DB, name string) {
	for _, operation := range []string{"create-admin", "delete-policy"} {
		t.Run(operation, func(t *testing.T) {
			for _, scenario := range []string{"success", "nil", "entry-canceled", "expired", "cancel-before", "error-before", "both-before", "cancel-after", "error-after", "both-after", "missing-capability"} {
				t.Run(scenario, func(t *testing.T) {
					db, err := New(owner, "record-"+name+operation+scenario)
					if err != nil {
						t.Fatal(err)
					}
					adm := &linkedca.Admin{
						Subject:       "write@example.test",
						ProvisionerId: "record-writes",
						Type:          linkedca.Admin_ADMIN,
					}
					run := func(ctx context.Context) error { return db.CreateAdmin(ctx, adm) }
					if operation == "delete-policy" {
						if err := db.CreateAuthorityPolicy(t.Context(), &linkedca.Policy{}); err != nil {
							t.Fatal(err)
						}
						run = db.DeleteAuthorityPolicy
					}
					t.Cleanup(func() {
						table, key := adminsTable, []byte(adm.Id)
						if operation == "delete-policy" {
							table, key = authorityPoliciesTable, []byte(db.authorityID)
						}
						if err := owner.Del(table, key); err != nil {
							t.Error(err)
						}
					})
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					native := errors.New("injected write observation failure")
					probe := &adminRecordProbe{DB: &authoritydb.DB{DB: owner}}
					db.db = probe
					var cause error
					wantWrites := 1
					committed := scenario == "success" || strings.HasSuffix(scenario, "-after")
					wantError := scenario != "success" && scenario != "cancel-after"
					switch scenario {
					case "nil":
						ctx = nil
						wantWrites = 0
					case "entry-canceled":
						cancel()
						cause = context.Canceled
						wantWrites = 0
					case "expired":
						var release context.CancelFunc
						ctx, release = context.WithDeadline(ctx, time.Now().Add(-time.Second))
						defer release()
						cause = context.DeadlineExceeded
						wantWrites = 0
					case "missing-capability":
						db.db = adminRecordReadOnly{owner}
						cause = database.ErrOpNotSupported
						wantWrites = 0
					}
					probe.beforeWrite = strings.HasSuffix(scenario, "-before")
					if strings.HasPrefix(scenario, "cancel-") || strings.HasPrefix(scenario, "both-") {
						probe.writeCancel = cancel
						if wantError {
							cause = context.Canceled
						}
					}
					if strings.HasPrefix(scenario, "error-") || strings.HasPrefix(scenario, "both-") {
						probe.writeError = native
					}
					err = run(ctx)
					db.db = owner
					if (err != nil) != wantError || probe.writes != wantWrites || cause != nil && !errors.Is(err, cause) {
						t.Fatalf("write result, cause or call count differs: %v", err)
					}
					if probe.writeError != nil && !errors.Is(err, native) {
						t.Fatal("write diagnostic lost")
					}
					table, key := adminsTable, []byte(adm.Id)
					wantPresent := committed
					if operation == "delete-policy" {
						table, key = authorityPoliciesTable, []byte(db.authorityID)
						wantPresent = !committed
					}
					value, observed := database.ReadContext(t.Context(), owner, table, key)
					if wantPresent {
						if observed != nil || len(value) == 0 {
							t.Fatalf("durable result disappeared: %v", observed)
						}
					} else if !storage.IsErrNotFound(observed) {
						t.Fatalf("unexpected durable effect: %v", observed)
					}
				})
			}
		})
	}
	t.Run("comparison-conflict", func(t *testing.T) {
		db, err := New(owner, "conflict-"+name)
		if err != nil {
			t.Fatal(err)
		}
		adm := &linkedca.Admin{
			Subject:       "unchanged@example.test",
			ProvisionerId: "record-writes",
			Type:          linkedca.Admin_ADMIN,
		}
		if err := db.CreateAdmin(t.Context(), adm); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := owner.Del(adminsTable, []byte(adm.Id)); err != nil {
				t.Error(err)
			}
		})
		old, err := db.getDBAdmin(t.Context(), adm.Id)
		if err != nil {
			t.Fatal(err)
		}
		next := old.clone()
		next.Type = linkedca.Admin_SUPER_ADMIN
		old.Subject = "stale@example.test"
		probe := &adminRecordProbe{DB: &authoritydb.DB{DB: owner}}
		db.db = probe
		err = db.save(t.Context(), adm.Id, next, old, "admin", adminsTable)
		db.db = owner
		if err == nil || probe.writes != 1 {
			t.Fatal("comparison conflict ignored or retried")
		}
		observed, err := db.GetAdmin(t.Context(), adm.Id)
		if err != nil || observed.Type != linkedca.Admin_ADMIN || observed.Subject != adm.Subject {
			t.Fatal("failed comparison changed the record")
		}
	})
	t.Run("marshal-diagnostic", func(t *testing.T) {
		const marker = "fixture-value-not-for-diagnostics"
		bad := struct {
			Label   string
			Invalid chan int
		}{
			Label:   marker,
			Invalid: make(chan int),
		}
		probe := &adminRecordProbe{DB: &authoritydb.DB{DB: owner}}
		db := &DB{db: probe}
		for _, oldFails := range []bool{false, true} {
			var next, old any = bad, nil
			if oldFails {
				next, old = map[string]string{"public": "value"}, bad
			}
			err := db.save(t.Context(), "invalid", next, old, "fixture", adminsTable)
			var unsupported *json.UnsupportedTypeError
			if err == nil || strings.Contains(err.Error(), marker) || !errors.As(err, &unsupported) || probe.writes != 0 {
				t.Fatal("marshal diagnostic exposed data, lost its cause or wrote storage")
			}
		}
	})
}
