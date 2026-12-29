// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/smallstep/nosql/database"
)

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
