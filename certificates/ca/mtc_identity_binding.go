// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

// MTCIdentityBinding is the public result of the first explicit identity
// binding. It grants no service, signing or append permission.
type MTCIdentityBinding struct {
	Authority uuid.UUID              `json:"authority"`
	Journal   ledger.JournalIdentity `json:"journal"`
}

// BindLegacyMTCIdentity binds an existing version-3 MTC authority and journal
// that predate their UUID fields. The authorized operator must stop all writers,
// control the store paths, and authenticate the configuration's existing CA and
// mirror identities. expected confirms the authority UUID selected there.
// The two metadata writes are one nosql transaction. All existing PKI data,
// keys and auxiliary stores are retained. This never starts a service or makes
// a network request to a signer, guard or mirror. An already bound or partially
// bound store is refused; this is not repair, replay or automatic recovery.
func BindLegacyMTCIdentity(ctx context.Context, cfg *config.Config, expected uuid.UUID) (result MTCIdentityBinding, err error) {
	if ctx == nil || cfg == nil || cfg.DB == nil || cfg.MTC == nil || cfg.AuthorityConfig == nil ||
		expected == uuid.Nil || cfg.AuthorityConfig.AuthorityID != expected.String() {
		return result, errors.New("MTC identity binding requires an exact configured authority UUID")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if cfg.Validate() != nil {
		return result, errors.New("MTC identity binding configuration is invalid")
	}
	want, err := configuredAuthorityRole(cfg, &options{})
	if err != nil || want.Role != string(mtcAuthorityRole) {
		return result, errors.New("MTC identity binding requires the original MTC authority role")
	}
	want.Version = 3
	store, err := openRoleStore(cfg.DB, false)
	if err != nil {
		return result, errors.New("MTC identity binding store is unavailable")
	}
	defer func() {
		if closeErr := store.Shutdown(); closeErr != nil {
			err = errors.Join(err, errors.New("MTC identity binding store could not close"))
		}
	}()
	previous, err := store.GetBoundedContext(ctx, authorityRoleTable, authorityRoleKey, 4096)
	if err != nil {
		return result, errors.Join(errors.New("MTC identity binding requires an existing durable role"), ctx.Err())
	}
	if isSQLAuthorityStore(cfg.DB) {
		ids, err := decodeMTCSQLDomainIDs(previous, cfg.MTC.Lifecycle != nil)
		if err != nil {
			return result, errors.New("MTC identity binding auxiliary domains are invalid")
		}
		want.ViewDomainID = bytes.Clone(ids.View[:])
		if cfg.MTC.Lifecycle != nil {
			want.LifecycleStateDomainID = bytes.Clone(ids.State[:])
			want.LifecycleAnchorDomainID = bytes.Clone(ids.Anchor[:])
		}
	}
	legacy := want
	legacy.AuthorityID = ""
	legacyWire, err := json.Marshal(legacy)
	if err != nil || !bytes.Equal(previous, legacyWire) {
		return result, errors.New("MTC identity binding requires the exact unbound legacy role")
	}
	next, err := json.Marshal(want)
	if err != nil {
		return result, errors.New("MTC identity binding role encoding failed")
	}
	tx := new(database.Tx)
	limit := certificate.DefaultLimits().MaxCertificateBytes
	journal, err := ledger.AddLegacyNoSQLJournalIdentity(ctx, tx, store, want.Origin, cfg.MTC.MaxEntries, limit, limit)
	if err != nil {
		return result, errors.Join(errors.New("MTC identity binding journal is invalid or already bound"), ctx.Err())
	}
	tx.Cmp(authorityRoleTable, authorityRoleKey, previous)
	tx.Set(authorityRoleTable, authorityRoleKey, next)
	if err := store.UpdateContext(ctx, tx); err != nil {
		return result, errors.Join(errors.New("MTC identity binding was not confirmed; inspect the existing identities before further action"), ctx.Err())
	}
	return MTCIdentityBinding{
		Authority: expected,
		Journal:   journal,
	}, nil
}
