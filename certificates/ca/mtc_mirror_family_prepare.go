// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

// Retain the already validated owner until mirror preparation finishes. The
// operator must stop all writers; this does not coordinate remote processes.
// No key is loaded and no store is initialized by this preflight.
func openMTCMirrorFamilyPreflight(ctx context.Context, cfg *config.Config,
) (owner *db.DB, number uint16, head checkpoint.State, err error) {
	if ctx == nil || cfg == nil || cfg.MTC == nil || cfg.MTC.LastLogNumber == 0 ||
		cfg.MTC.ValidateLogFamily(cfg.DB) != nil {
		return nil, 0, head, errors.New("MTC mirror family configuration is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, head, err
	}
	owner, err = openRoleStore(cfg.DB, false)
	if err != nil {
		return nil, 0, head, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, owner.Shutdown())
			owner = nil
		}
	}()
	if err = ensureAuthorityRole(owner, cfg, &options{}); err != nil {
		return owner, 0, head, err
	}
	family, err := openConfiguredMTCFamily(ctx, owner, cfg.MTC)
	if err != nil {
		return owner, 0, head, err
	}
	limit := certificate.DefaultLimits().MaxCertificateBytes
	if err = family.CheckClosedCompletions(ctx, time.Now(), limit, limit); err != nil {
		return owner, 0, head, err
	}
	_, number, err = family.Current(ctx)
	if err != nil {
		return owner, 0, head, err
	}
	journal, err := family.Journal(ctx, number, limit, limit)
	if err != nil {
		return owner, 0, head, err
	}
	head, err = journal.State()
	if err != nil {
		return owner, 0, head, err
	}
	published, err := journal.Published()
	if err != nil || published != head {
		return owner, 0, head, errors.Join(ledger.ErrConflict, err)
	}
	_, pending, err := journal.Pending()
	if err != nil || pending {
		return owner, 0, head, errors.Join(ledger.ErrConflict, err)
	}
	if head.Size != 0 {
		observed, note, found, readErr := journal.PublishedCheckpoint()
		if readErr != nil || !found || observed != head {
			return owner, 0, head, errors.Join(ledger.ErrCorrupt, readErr)
		}
		if err = verifyMTCMirrorChangeNote(cfg.MTC, head, note); err != nil {
			return owner, 0, head, err
		}
	}
	return owner, number, head, ctx.Err()
}
