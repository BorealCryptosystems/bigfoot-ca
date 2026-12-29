// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/smallstep/nosql/database"
)

// ResolveOrigin reads the catalog and resolves one canonical, existing origin.
// It never falls back to the current log, creates a future journal or grants
// access to an order. Callers must authenticate and authorize that order first.
func (f *NoSQLFamily) ResolveOrigin(ctx context.Context, origin string) (uint16, error) {
	state, _, err := f.read(ctx)
	if err != nil {
		return 0, err
	}
	number, err := f.numberForOrigin(origin)
	if err != nil {
		return 0, err
	}
	if number > state.current {
		return 0, ErrCorrupt
	}
	return number, nil
}

// FamilyBinding verifies the journal's membership and exact borrowed owner.
// Equal UUIDs in separate stores are insufficient. It rechecks the catalog and
// journal identity without modifying either, and grants no append permission.
// The supplied owner must be the same comparable handle used to open the family.
func (j *NoSQLJournal) FamilyBinding(ctx context.Context, owner database.DB) (NoSQLFamilyIdentity, error) {
	if j == nil || j.family == nil || nilNoSQLDependency(owner) ||
		!reflect.ValueOf(owner).Comparable() || !reflect.ValueOf(j.family.store).Comparable() ||
		owner != j.family.store {
		return NoSQLFamilyIdentity{}, ErrCorrupt
	}
	identity, current, err := j.family.Current(ctx)
	if err != nil {
		return NoSQLFamilyIdentity{}, err
	}
	if j.familyNumber == 0 || j.familyNumber > current {
		return NoSQLFamilyIdentity{}, ErrCorrupt
	}
	origin, err := certificate.LogOrigin(j.family.config.CAID, j.familyNumber)
	if err != nil {
		return NoSQLFamilyIdentity{}, err
	}
	observed, err := j.Identity()
	if err != nil {
		return NoSQLFamilyIdentity{}, err
	}
	if observed.Domain != identity.Domain || observed.Origin != origin {
		return NoSQLFamilyIdentity{}, ErrCorrupt
	}
	return identity, nil
}

// CheckJournal validates the exact borrowed owner and immutable family binding
// of an existing journal. Matching UUIDs in a copied store are insufficient.
func (f *NoSQLFamily) CheckJournal(ctx context.Context, journal *NoSQLJournal) error {
	if f == nil || journal == nil {
		return ErrCorrupt
	}
	identity, err := journal.FamilyBinding(ctx, f.store)
	if err != nil {
		return err
	}
	expected, _, err := f.Current(ctx)
	if err != nil {
		return err
	}
	if identity != expected {
		return ErrCorrupt
	}
	return nil
}

// The family wrapper owns no connection. Effect authorization remains bound
// to its exact owner, never to an equal UUID in another physical store.
func (j *NoSQLJournal) sharesEffectOwner(authority noSQLLandmarkAuthority) bool {
	if j == nil || authority == nil {
		return false
	}
	if j.family == nil {
		return authority.SharesJournalStore(j.db)
	}
	if !authority.SharesJournalStore(j.family.store) {
		return false
	}
	_, err := j.FamilyBinding(context.Background(), j.family.store)
	return err == nil
}
