// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"errors"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/smallstep/nosql/database"
)

// CheckOwner validates the immutable family against the exact borrowed nosql
// handle. It opens no store and conveys no authorization to issue certificates.
func (f *NoSQLFamily) CheckOwner(ctx context.Context, owner database.DB) error {
	if f == nil || nilNoSQLDependency(owner) ||
		!reflect.ValueOf(owner).Comparable() || !reflect.ValueOf(f.store).Comparable() ||
		owner != f.store {
		return ErrCorrupt
	}
	_, _, err := f.read(ctx)
	return err
}

// CompareCurrent adds the catalog snapshot to a caller-owned transaction on
// the same nosql handle. The origin must already have been fixed by the caller;
// this method never selects a replacement origin. The caller must commit this
// transaction before performing an effect. A conflict or uncertain commit is
// not permission to submit an operation. On failure tx is unchanged.
func (f *NoSQLFamily) CompareCurrent(ctx context.Context, owner database.DB,
	tx *database.Tx, origin string,
) error {
	if tx == nil || origin == "" {
		return ErrCorrupt
	}
	if err := f.CheckOwner(ctx, owner); err != nil {
		return err
	}
	state, raw, err := f.read(ctx)
	if err != nil {
		return err
	}
	expected, err := certificate.LogOrigin(f.config.CAID, state.current)
	if err != nil {
		return err
	}
	if origin != expected {
		return ErrClosedJournal
	}
	if _, err := f.scope(ctx, state.current); err != nil {
		return err
	}
	tx.Cmp(noSQLFamilyTable, noSQLFamilyKey, raw)
	return nil
}

// RequireNoLocalFamily refuses using a family store through an unbound
// single-log adapter. Inspection is bounded and read-only; missing inspection
// capabilities or corrupt metadata never become a single-log fallback.
// Role initialization and changing layouts require an offline owner.
func RequireNoLocalFamily(ctx context.Context, owner database.DB) error {
	if ctx == nil || nilNoSQLDependency(owner) {
		return ErrCorrupt
	}
	reader, ok := owner.(database.ContextBoundedReader)
	if !ok {
		return database.ErrOpNotSupported
	}
	for _, item := range []struct {
		table, key []byte
		limit      int
	}{
		{noSQLFamilyTable, noSQLFamilyKey, familyCatalogBytes},
		{logstore.LayoutTable(), []byte("layout"), 1},
	} {
		_, err := reader.GetBoundedContext(ctx, item.table, item.key, item.limit)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !database.IsErrNotFound(err) {
			return errors.Join(ErrCorrupt, err)
		}
	}
	return nil
}
