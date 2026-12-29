// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// CRLOrigin identifies the authority's single CRL slot. A family uses its
// first origin across rotations; issuance and revocation authorization still
// use the exact journal origin. This read neither creates nor migrates a slot.
func (j *NoSQLJournal) CRLOrigin(ctx context.Context) (string, error) {
	if j == nil || ctx == nil || j.db == nil {
		return "", ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if j.family != nil {
		if _, err := j.FamilyBinding(ctx, j.family.store); err != nil {
			return "", err
		}
		return certificate.LogOrigin(j.family.config.CAID, 1)
	}
	state, err := j.State()
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return state.Origin, nil
}

// ContainsCRLSerial checks a completed issuance in the CRL population. It
// selects only the serial's existing journal, with the same bounded reads,
// and never scans or creates other journals. It grants no revocation right.
func (j *NoSQLJournal) ContainsCRLSerial(ctx context.Context, serial uint64) (bool, error) {
	if _, err := j.CRLOrigin(ctx); err != nil {
		return false, err
	}
	selected := j
	if j.family != nil {
		_, current, err := j.family.Current(ctx)
		if err != nil {
			return false, err
		}
		number := uint16(serial >> 48)
		if number == 0 || number > current || serial&merkle.MaxTreeSize >= j.family.config.Capacity {
			return false, nil
		}
		selected, err = j.family.Journal(ctx, number, j.maxEntryBytes, j.maxPayloadBytes)
		if err != nil {
			return false, err
		}
	}
	found, err := selected.ContainsCompletedSerial(serial)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return found, nil
}
