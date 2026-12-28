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
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
)

type authzContextProbe struct {
	afterClock func() error
	storage.DB
	reads, writes, pages, legacy int
	beforeWrite                  func() error
	afterWrite                   func() error
	afterRead                    func() error
	afterPage                    func() error
}

func (p *authzContextProbe) GetBoundedContext(ctx context.Context, table, key []byte, limit int) ([]byte, error) {
	p.reads++
	value, err := p.DB.(database.ContextBoundedReader).GetBoundedContext(ctx, table, key, limit)
	if p.afterRead != nil {
		err = errors.Join(err, p.afterRead())
	}
	return database.FinishContextRead(ctx, value, err)
}

func (p *authzContextProbe) Update(tx *database.Tx) error {
	p.legacy++
	return p.UpdateContext(context.Background(), tx)
}

func (p *authzContextProbe) UpdateContext(ctx context.Context, tx *database.Tx) error {
	p.writes++
	if p.beforeWrite != nil {
		if err := p.beforeWrite(); err != nil {
			return database.FinishContextUpdate(ctx, tx, err)
		}
	}
	err := p.DB.(database.ContextUpdater).UpdateContext(ctx, tx)
	if err == nil && p.afterWrite != nil {
		err = p.afterWrite()
	}
	return database.FinishContextUpdate(ctx, tx, err)
}

func (p *authzContextProbe) ListPage(table, after []byte, limit, maxValue int) ([]*database.Entry, error) {
	p.legacy++
	return p.ListPageContext(context.Background(), table, after, limit, maxValue)
}

func (p *authzContextProbe) ListPageContext(ctx context.Context, table, after []byte, limit, maxValue int) ([]*database.Entry, error) {
	p.pages++
	if limit != 1 || maxValue != 128 {
		return nil, errors.New("name query lost its bounds")
	}
	page, err := p.DB.(database.ContextPager).ListPageContext(ctx, table, after, limit, maxValue)
	if p.afterPage != nil {
		err = errors.Join(err, p.afterPage())
	}
	return database.FinishContextPage(ctx, page, err)
}

func (p *authzContextProbe) ServerNow(ctx context.Context) (time.Time, error) {
	now, err := p.DB.(database.ServerClock).ServerNow(ctx)
	if p.afterClock != nil {
		err = errors.Join(err, p.afterClock())
	}
	return now, err
}

func exerciseAuthorizationStores(t *testing.T, shared bool, run func(*testing.T, *DB, storage.DB)) {
	t.Helper()
	type target struct {
		name string
		dsn  string
	}
	targets := []target{}
	if shared {
		for _, b := range testutil.SQLBackends(t) {
			targets = append(targets, target{
				name: b.Name,
				dsn:  b.DSN,
			})
		}
	} else {
		for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
			targets = append(targets, target{
				name: driver,
				dsn:  filepath.Join(t.TempDir(), driver),
			})
		}
	}
	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			raw, err := storage.New(target.name, target.dsn)
			if err != nil {
				t.Fatal("cannot open authorization fixture")
			}
			t.Cleanup(func() {
				if err := raw.Close(); err != nil {
					t.Error("cannot close authorization fixture")
				}
			})
			for _, mode := range []string{"direct", "authority"} {
				t.Run(mode, func(t *testing.T) {
					owner := raw
					if mode == "authority" {
						if shared {
							configured, err := authoritydb.OpenForRole(&authoritydb.Config{
								Type:       target.name,
								DataSource: target.dsn,
							})
							if err != nil {
								t.Fatal("cannot open configured authority fixture")
							}
							t.Cleanup(func() {
								if err := configured.Close(); err != nil {
									t.Error("cannot close configured authority")
								}
							})
							owner = configured
						} else {
							owner = &authoritydb.DB{DB: raw}
						}
					}
					adapter, err := newMigratedACMEStore(t, owner)
					if err != nil {
						t.Fatal(err)
					}
					if !adapter.popSupported || adapter.sqlShared != shared {
						t.Fatal("fixture capability mismatch")
					}
					run(t, adapter, owner)
				})
			}
		})
	}
}
