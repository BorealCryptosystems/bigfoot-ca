// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql/database"
	"google.golang.org/protobuf/proto"
)

// SupportsScopedPolicies requires exclusive ownership of cached provisioners.
// A shared SQL pool cannot invalidate another instance’s local cache.
func (db *DB) SupportsScopedPolicies() bool {
	if db == nil {
		return false
	}
	store := db.db
	if wrapped, ok := store.(*authoritydb.DB); ok {
		if wrapped == nil {
			return false
		}
		if wrapped.SQLSchemaValidationOnly() {
			return wrapped.ExclusiveSQLAdmin()
		}
		store = wrapped.DB
	}
	return database.ScopeOf(store) == database.ExclusiveFileTransactions
}

// ReadsSharedProfiles describes a server handle, never permission to edit
// a cached policy. All provisioner writes still require the existing
// conditional-write path and exclusive ownership for scoped controls.
func (db *DB) ReadsSharedProfiles() bool {
	if db == nil {
		return false
	}
	owner, ok := db.db.(*authoritydb.DB)
	return ok && owner.SQLSchemaValidationOnly() && !owner.ExclusiveSQLAdmin() &&
		database.ScopeOf(owner.DB) == database.SharedTransactions
}

type policySnapshotKey struct{}
type eabCheckKey struct{}

// WithEABDisableCheck supplies the account store's bounded check. It runs
// under the provisioner writer lock, excluding EAB key creation.
func WithEABDisableCheck(ctx context.Context, check func(string) error) context.Context {
	return context.WithValue(ctx, eabCheckKey{}, check)
}

// WithPolicySnapshot pins the full provisioner that the policy handler read.
// A stale request must not overwrite a concurrent template or webhook update.
func WithPolicySnapshot(ctx context.Context, current *linkedca.Provisioner) context.Context {
	return context.WithValue(ctx, policySnapshotKey{}, proto.Clone(current))
}

// ValidateScopedPolicyUpdate runs under the authority's writer lock before
// modifying its cache. Ordinary provisioner edits must preserve the policy.
func (db *DB) ValidateScopedPolicyUpdate(ctx context.Context, next *linkedca.Provisioner) error {
	current, err := db.GetProvisioner(ctx, next.GetId())
	if err != nil {
		return err
	}
	expected, scoped := ctx.Value(policySnapshotKey{}).(*linkedca.Provisioner)
	if !scoped {
		if db.SupportsScopedPolicies() && current.GetDetails().GetACME().GetRequireEab() &&
			!next.GetDetails().GetACME().GetRequireEab() {
			actor, ok := linkedca.AdminFromContext(ctx)
			if !ok || actor.GetType() != linkedca.Admin_SUPER_ADMIN {
				return admin.NewError(admin.ErrorUnauthorizedType, "disabling EAB requires a super administrator")
			}
			check, present := ctx.Value(eabCheckKey{}).(func(string) error)
			if !present || check == nil {
				return admin.NewErrorISE("EAB policy check unavailable")
			}
			if err := check(current.Id); err != nil {
				return err
			}
		}
		if !proto.Equal(current.Policy, next.Policy) {
			return admin.NewError(admin.ErrorConflictType, "use the scoped endpoint to change provisioner policy")
		}
		return nil
	}
	actor, ok := linkedca.AdminFromContext(ctx)
	if !db.SupportsScopedPolicies() || !ok || actor.GetType() != linkedca.Admin_SUPER_ADMIN {
		return admin.NewError(admin.ErrorUnauthorizedType, "scoped policy update is not authorized")
	}
	if !proto.Equal(current, expected) {
		return admin.NewError(admin.ErrorConflictType, "provisioner has changed")
	}
	projected := proto.Clone(current).(*linkedca.Provisioner)
	projected.Policy = next.Policy
	if !proto.Equal(projected, next) {
		return admin.NewError(admin.ErrorBadRequestType, "unexpected provisioner change")
	}
	return nil
}
