// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/linkedca"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

// This probe observes an actual driver list before injecting its failure.
type adminListProbe struct {
	database.DB
	cancel  context.CancelFunc
	failure error
	calls   int
}

func (p *adminListProbe) ListContext(ctx context.Context, table []byte) ([]*database.Entry, error) {
	p.calls++
	entries, err := p.DB.(database.ContextLister).ListContext(ctx, table)
	if p.cancel != nil {
		p.cancel()
	}
	return entries, errors.Join(err, p.failure)
}

func TestAdminListContextLocal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			raw, err := storage.New(driver, filepath.Join(t.TempDir(), "admin.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error(err)
				}
			})
			exerciseAdminListContext(t, raw)
		})
	}
}

func TestAdminListContextShared(t *testing.T) {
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
			exerciseAdminListContext(t, raw)
		})
	}
}

func exerciseAdminListContext(t *testing.T, raw storage.DB) {
	for _, wrapped := range []bool{false, true} {
		name := "direct"
		owner := raw
		if wrapped {
			name = "authority"
			owner = &authoritydb.DB{DB: raw}
		}
		t.Run(name, func(t *testing.T) {
			db, err := New(owner, "list-"+name)
			if err != nil {
				t.Fatal(err)
			}
			foreign, err := New(owner, "foreign-"+name)
			if err != nil {
				t.Fatal(err)
			}
			var wantAdmin, wantProvisioner string
			for _, kind := range []string{"active", "deleted", "foreign"} {
				writer := db
				if kind == "foreign" {
					writer = foreign
				}
				adm := &linkedca.Admin{
					Subject:       kind + "@example.test",
					ProvisionerId: "list-provisioner",
					Type:          linkedca.Admin_ADMIN,
				}
				if err := writer.CreateAdmin(t.Context(), adm); err != nil {
					t.Fatal(err)
				}
				prov := &linkedca.Provisioner{
					Name: kind,
					Type: linkedca.Provisioner_ACME,
					Details: &linkedca.ProvisionerDetails{
						Data: &linkedca.ProvisionerDetails_ACME{
							ACME: &linkedca.ACMEProvisioner{},
						},
					},
				}
				if err := writer.CreateProvisioner(t.Context(), prov); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := owner.Del(adminsTable, []byte(adm.Id)); err != nil {
						t.Error(err)
					}
					if err := owner.Del(provisionersTable, []byte(prov.Id)); err != nil {
						t.Error(err)
					}
				})
				if kind == "active" {
					wantAdmin, wantProvisioner = adm.Id, prov.Id
				}
				if kind == "deleted" {
					if err := writer.DeleteAdmin(t.Context(), adm.Id); err != nil {
						t.Fatal(err)
					}
					if err := writer.DeleteProvisioner(t.Context(), prov.Id); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, op := range []struct {
				name string
				want string
				run  func(context.Context) ([]string, error)
			}{
				{
					name: "admins",
					want: wantAdmin,
					run: func(ctx context.Context) ([]string, error) {
						rows, err := db.GetAdmins(ctx)
						var ids []string
						for _, row := range rows {
							ids = append(ids, row.Id)
						}
						return ids, err
					},
				},
				{
					name: "provisioners",
					want: wantProvisioner,
					run: func(ctx context.Context) ([]string, error) {
						rows, err := db.GetProvisioners(ctx)
						var ids []string
						for _, row := range rows {
							ids = append(ids, row.Id)
						}
						return ids, err
					},
				},
			} {
				t.Run(op.name, func(t *testing.T) {
					ids, err := op.run(t.Context())
					if err != nil || len(ids) != 1 || ids[0] != op.want {
						t.Fatalf("authority/deletion filter differs: %v", err)
					}
					for _, scenario := range []string{"nil", "entry-canceled", "expired", "cancel", "error", "both", "missing-capability"} {
						t.Run(scenario, func(t *testing.T) {
							ctx, cancel := context.WithCancel(t.Context())
							defer cancel()
							native := errors.New("injected admin list observation failure")
							probe := &adminListProbe{DB: owner}
							db.db = probe
							defer func() { db.db = owner }()
							var cause error
							wantCalls := 0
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
							case "cancel", "both":
								probe.cancel = cancel
								cause = context.Canceled
								wantCalls = 1
							case "error":
								wantCalls = 1
							case "missing-capability":
								db.db = struct{ database.DB }{owner}
								cause = database.ErrOpNotSupported
							}
							if scenario == "error" || scenario == "both" {
								probe.failure = native
							}
							ids, err := op.run(ctx)
							if ids != nil || err == nil || probe.calls != wantCalls || cause != nil && !errors.Is(err, cause) {
								t.Fatalf("partial list, lost cause or repeated read: %v", err)
							}
							if probe.failure != nil && !errors.Is(err, native) {
								t.Fatal("native list error lost")
							}
						})
					}
				})
			}
		})
	}
}
