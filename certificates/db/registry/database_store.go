// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func databaseTable(site Site) []byte {
	return []byte("bigfoot_registry_" + strings.ReplaceAll(site.Domain.String(), "-", ""))
}

// PrepareDatabaseSchema prepares only the selected registry's storage schema.
// Runtime connections must call validation, never this initialization entry.
func PrepareDatabaseSchema(db database.TransactionalDB, site Site) error {
	if db == nil || !site.valid() {
		return ErrInvalid
	}
	if err := nosql.ValidateDriverHandle(string(site.Engine), db); err != nil {
		return ErrStore
	}
	if site.Engine == Memory {
		return db.CreateTable(databaseTable(site))
	}
	if site.Engine != PostgreSQL && site.Engine != MySQL {
		return ErrInvalid
	}
	schema, ok := db.(database.AtomicSchema)
	if !ok {
		return ErrStore
	}
	return schema.EnsureTransactionCapacity(databaseTable(site), registryLimits, true)
}

var registryLimits = database.TransactionLimits{MaxKeyBytes: maxIndexKey, MaxValueBytes: maxRecord}

// InitializeDatabase records a previously approved initialization identity and
// its exact CSR in one transaction. The caller owns the connection, and must
// prepare the schema separately. It does not generate a key or sign a CSR.
// The trusted possession check may invoke the configured signer for its fresh
// challenge.
func InitializeDatabase(ctx context.Context, db database.TransactionalDB, site Site, csr []byte, verify PossessionCheck) (Config, error) {
	if ctx == nil || db == nil || !site.valid() || verify == nil || present(site.Source) {
		return Config{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	if err := databaseBinding(db, site); err != nil {
		return Config{}, err
	}
	config, spki, err := validateEnrollment(site, csr)
	if err != nil {
		return Config{}, err
	}
	var challenge [32]byte
	if _, err = rand.Read(challenge[:]); err != nil {
		return Config{}, ErrStore
	}
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	if err = verify(site, bytes.Clone(spki), challenge[:]); err != nil {
		return Config{}, ErrInvalid
	}
	started := false
	err = db.Modify(ctx, registryLimits, func(tx database.WriteTransaction) error {
		started = true
		exists, err := tx.TableExists(databaseTable(site))
		if err != nil {
			return err
		}
		if !exists {
			return ErrStore
		}
		_, err = tx.Get(databaseTable(site), encode([]byte("site")))
		if err == nil {
			// An already initialized registry is never reset, even with the same CSR.
			return ErrConflict
		}
		if !database.IsErrNotFound(err) {
			return err
		}
		empty := true
		if err := tx.Scan(databaseTable(site), database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
			empty = false
			return false, nil
		}); err != nil {
			return err
		}
		if !empty {
			return ErrConflict
		}
		adapter := databaseTransaction(tx, tx, databaseTable(site))
		if err := immutableBytes(adapter, config.index("initial-csr", site.Attempt[:]), csr); err != nil {
			return err
		}
		return insert(adapter, encode([]byte("site")), config)
	})
	if err != nil {
		if !started && ctx.Err() != nil {
			return Config{}, ctx.Err()
		}
		return Config{}, errors.Join(ErrStore, err)
	}
	return config, nil
}

func databaseBinding(db database.TransactionalDB, site Site) error {
	engine := site.Engine
	if engine != PostgreSQL && engine != MySQL && engine != Memory {
		return ErrInvalid
	}
	if err := nosql.ValidateDriverHandle(string(engine), db); err != nil {
		return ErrStore
	}
	scope := database.ScopeOf(db)
	if engine == Memory {
		if scope != database.EphemeralTransactions {
			return ErrStore
		}
	} else {
		if scope != database.SharedTransactions {
			return ErrStore
		}
		schema, ok := db.(database.AtomicSchema)
		if !ok {
			return ErrStore
		}
		if err := schema.EnsureTransactionCapacity(databaseTable(site), registryLimits, false); err != nil {
			return errors.Join(ErrStore, err)
		}
	}
	return nil
}

// OpenDatabase consumes its connection on success only. It validates the
// independently supplied configuration before exposing any registry operation.
// SQL writer coordination is a separate capability; a local Guard cannot be
// installed on a shared registry.
func OpenDatabase(db database.TransactionalDB, c Config) (*Store, error) {
	if db == nil || !c.valid() || present(c.Site.Source) {
		return nil, ErrInvalid
	}
	if err := databaseBinding(db, c.Site); err != nil {
		return nil, err
	}
	var owner io.Closer
	if c.Site.Engine == Memory {
		capacity, ok := db.(database.AtomicOwnership)
		if !ok {
			return nil, ErrStore
		}
		var err error
		owner, err = capacity.AcquireAtomicOwner()
		if err != nil {
			if errors.Is(err, database.ErrCompareFailed) {
				return nil, ErrBusy
			}
			if errors.Is(err, database.ErrTransactionClosed) {
				return nil, ErrClosed
			}
			return nil, ErrStore
		}
	}
	ok := false
	defer func() {
		if !ok && owner != nil {
			owner.Close()
		}
	}()
	if err := db.View(context.Background(), registryLimits, func(tx database.ReadTransaction) error {
		return checkMode(databaseTransaction(tx, nil, databaseTable(c.Site)), c, false)
	}); err != nil {
		return nil, errors.Join(ErrStore, err)
	}
	backend, err := transactionalBackend(db, databaseTable(c.Site), false)
	if err != nil {
		return nil, err
	}
	ok = true
	return &Store{owner: owner, db: backend, config: c, now: time.Now, scope: database.ScopeOf(db)}, nil
}

func databaseTransaction(tx database.ReadTransaction, writer database.WriteTransaction, table []byte) transaction {
	return transaction{
		peer: func(c Config) (transaction, error) {
			target := databaseTable(c.Site)
			exists, err := tx.TableExists(target)
			if err != nil || !exists {
				return transaction{}, ErrStore
			}
			peer := databaseTransaction(tx, writer, target)
			if err := checkMode(peer, c, false); err != nil {
				return transaction{}, err
			}
			return peer, nil
		},
		serverNow: func() (time.Time, error) {
			clock, ok := tx.(database.TransactionClock)
			if !ok {
				return time.Time{}, ErrStore
			}
			now, err := clock.ServerNow()
			if err != nil || now.IsZero() {
				return time.Time{}, ErrStore
			}
			return now.UTC(), nil
		},
		get: func(key []byte) ([]byte, error) {
			v, e := tx.Get(table, key)
			if database.IsErrNotFound(e) {
				return nil, ErrMissing
			}
			if e != nil {
				return nil, ErrStore
			}
			return v, nil
		},
		set: func(key, value []byte) error {
			if writer == nil {
				return database.ErrTransactionReadOnly
			}
			return writer.Set(table, key, value)
		},
		del: func(key []byte) error {
			if writer == nil {
				return database.ErrTransactionReadOnly
			}
			return writer.Del(table, key)
		},
		walk: func(visit func([]byte, []byte) error) error { return walkTransaction(tx, table, nil, visit) },
		walkPrefix: func(prefix []byte, visit func([]byte, []byte) error) error {
			return walkTransaction(tx, table, prefix, visit)
		},
	}
}
