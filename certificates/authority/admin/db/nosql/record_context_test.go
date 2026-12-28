// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/linkedca"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// Faults are injected around actual operations of an exclusively named store.
type adminRecordProbe struct {
	*authoritydb.DB
	readCancel  context.CancelFunc
	readError   error
	writeCancel context.CancelFunc
	writeError  error
	beforeWrite bool
	reads       int
	writes      int
}

func (p *adminRecordProbe) GetContext(ctx context.Context, table, key []byte) ([]byte, error) {
	p.reads++
	value, err := p.DB.GetContext(ctx, table, key)
	if p.readCancel != nil {
		p.readCancel()
	}
	return value, errors.Join(err, p.readError)
}

func (p *adminRecordProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	p.writes++
	if p.beforeWrite && p.writeCancel != nil {
		p.writeCancel()
	}
	if p.beforeWrite && p.writeError != nil {
		return p.writeError
	}
	err := p.DB.UpdateContext(ctx, tx)
	if !p.beforeWrite && p.writeCancel != nil {
		p.writeCancel()
	}
	return errors.Join(err, p.writeError)
}

// Hide only write capability, retaining the real contextual reader.
type adminRecordReadOnly struct{ database.DB }

func (s adminRecordReadOnly) GetContext(ctx context.Context, table, key []byte) ([]byte, error) {
	return s.DB.(database.ContextReader).GetContext(ctx, table, key)
}

func TestAdminRecordContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := storage.New(driver, filepath.Join(t.TempDir(), "records.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseAdminRecordContext(t, raw)
		})
	}
}

func TestAdminRecordContextShared(t *testing.T) {
	for _, backend := range testutil.SQLBackends(t) {
		t.Run(backend.Name, func(t *testing.T) {
			raw, err := storage.New(backend.Name, backend.DSN)
			if err != nil {
				t.Fatal("cannot open isolated store")
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error("cannot close isolated store")
				}
			})
			exerciseAdminRecordContext(t, raw)
		})
	}
}

func exerciseAdminRecordContext(t *testing.T, raw storage.DB) {
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		owner := raw
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: raw}
		}
		t.Run(name, func(t *testing.T) {
			exerciseAdminRecordReads(t, owner, name)
			exerciseAdminRecordWrites(t, owner, name)
		})
	}
}

func exerciseAdminRecordReads(t *testing.T, owner storage.DB, name string) {
	db, err := New(owner, "record-reads-"+name)
	if err != nil {
		t.Fatal(err)
	}
	adm := &linkedca.Admin{
		Subject:       "records@example.test",
		ProvisionerId: "records-provisioner",
		Type:          linkedca.Admin_ADMIN,
	}
	if err := db.CreateAdmin(t.Context(), adm); err != nil {
		t.Fatal(err)
	}
	prov := &linkedca.Provisioner{
		Name: "records",
		Type: linkedca.Provisioner_ACME,
		Details: &linkedca.ProvisionerDetails{
			Data: &linkedca.ProvisionerDetails_ACME{
				ACME: &linkedca.ACMEProvisioner{},
			},
		},
	}
	if err := db.CreateProvisioner(t.Context(), prov); err != nil {
		t.Fatal(err)
	}
	policy := &linkedca.Policy{
		X509: &linkedca.X509Policy{
			Allow: &linkedca.X509Names{
				Dns: []string{"fixture.example.test"},
			},
		},
	}
	if err := db.CreateAuthorityPolicy(t.Context(), policy); err != nil {
		t.Fatal(err)
	}
	adm.Type = linkedca.Admin_SUPER_ADMIN
	if err := db.UpdateAdmin(t.Context(), adm); err != nil {
		t.Fatal(err)
	}
	prov.Name = "records-updated"
	if err := db.UpdateProvisioner(t.Context(), prov); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAuthorityPolicy(t.Context(), policy); err != nil {
		t.Fatal(err)
	}
	if value, err := db.GetAdmin(t.Context(), adm.Id); err != nil || value.Type != adm.Type {
		t.Fatalf("admin update differs: %v", err)
	}
	if value, err := db.GetProvisioner(t.Context(), prov.Id); err != nil || value.Name != prov.Name {
		t.Fatalf("provisioner update differs: %v", err)
	}
	t.Cleanup(func() {
		for _, item := range []struct {
			table []byte
			id    string
		}{
			{
				table: adminsTable,
				id:    adm.Id,
			},
			{
				table: provisionersTable,
				id:    prov.Id,
			},
			{
				table: authorityPoliciesTable,
				id:    db.authorityID,
			},
		} {
			if err := owner.Del(item.table, []byte(item.id)); err != nil {
				t.Error(err)
			}
		}
	})
	for _, op := range []struct {
		name string
		run  func(context.Context) (bool, error)
	}{
		{
			name: "admin",
			run: func(ctx context.Context) (bool, error) {
				value, err := db.GetAdmin(ctx, adm.Id)
				return value != nil, err
			},
		},
		{
			name: "provisioner",
			run: func(ctx context.Context) (bool, error) {
				value, err := db.GetProvisioner(ctx, prov.Id)
				return value != nil, err
			},
		},
		{
			name: "policy",
			run: func(ctx context.Context) (bool, error) {
				value, err := db.GetAuthorityPolicy(ctx)
				return value != nil, err
			},
		},
	} {
		t.Run("read-"+op.name, func(t *testing.T) {
			if found, err := op.run(t.Context()); !found || err != nil {
				t.Fatalf("stored administration record unavailable: %v", err)
			}
			for _, scenario := range []string{"nil", "entry-canceled", "expired", "cancel", "error", "both", "absence-and-cancel", "missing-capability"} {
				t.Run(scenario, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					native := errors.New("injected record observation failure")
					probe := &adminRecordProbe{DB: &authoritydb.DB{DB: owner}}
					db.db = probe
					defer func() { db.db = owner }()
					var cause error
					wantReads := 0
					switch scenario {
					case "nil":
						ctx = nil
					case "entry-canceled":
						cancel()
						cause = context.Canceled
					case "expired":
						var release context.CancelFunc
						ctx, release = context.WithDeadline(ctx, time.Now().Add(-time.Second))
						defer release()
						cause = context.DeadlineExceeded
					case "cancel", "both", "absence-and-cancel":
						probe.readCancel = cancel
						cause = context.Canceled
						wantReads = 1
					case "error":
						wantReads = 1
					case "missing-capability":
						db.db = struct{ database.DB }{owner}
						cause = database.ErrOpNotSupported
					}
					if scenario == "error" || scenario == "both" {
						probe.readError = native
					}
					if scenario == "absence-and-cancel" {
						probe.readError = database.ErrNotFound
					}
					found, err := op.run(ctx)
					if found || err == nil || probe.reads != wantReads || cause != nil && !errors.Is(err, cause) {
						t.Fatalf("read value, cause or call count differs: %v", err)
					}
					if probe.readError != nil && !errors.Is(err, probe.readError) {
						t.Fatal("storage cause lost")
					}
					var problem *admin.Error
					if ctx != nil && ctx.Err() != nil && errors.As(err, &problem) && problem.IsType(admin.ErrorNotFoundType) {
						t.Fatal("canceled observation became an absent record")
					}
					if probe.writes != 0 {
						t.Fatal("point read opened a write transaction")
					}
				})
			}
		})
	}
}
