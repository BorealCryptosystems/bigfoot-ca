// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/smallstep/nosql/database"
)

func (f *NoSQLFamily) numberForOrigin(origin string) (uint16, error) {
	name, err := certificate.Name(f.config.CAID)
	if err != nil {
		return 0, err
	}
	suffix, ok := strings.CutPrefix(origin, name+".0.")
	if !ok {
		return 0, ErrCorrupt
	}
	number, err := strconv.ParseUint(suffix, 10, 16)
	if err != nil || number == 0 || number > uint64(f.config.Last) ||
		strconv.FormatUint(number, 10) != suffix {
		return 0, ErrCorrupt
	}
	return uint16(number), nil
}

// CompareClosedUnsubmitted proves that a fixed request was not appended to
// its now-closed journal. On true it adds the catalog comparison to tx so the
// caller can make the owning order terminal atomically. It never removes a
// locator, rebinds a request, opens a file or submits an effect. False means no
// permission to abandon the request. Corrupt or unavailable evidence is an error.
// Closed journals cannot append: their append transaction compares the current
// catalog. Consequently absence observed after closure cannot race a new append.
// Layout replacement and restoring a store require the owner to be stopped.
func (f *NoSQLFamily) CompareClosedUnsubmitted(ctx context.Context, owner database.DB,
	tx *database.Tx, origin string, requestID [32]byte,
) (bool, error) {
	if tx == nil || requestID == [32]byte{} {
		return false, ErrCorrupt
	}
	if err := f.CheckOwner(ctx, owner); err != nil {
		return false, err
	}
	number, err := f.numberForOrigin(origin)
	if err != nil {
		return false, err
	}
	state, raw, err := f.read(ctx)
	if err != nil {
		return false, err
	}
	if number > state.current {
		return false, ErrCorrupt
	}
	if number == state.current {
		return false, nil
	}
	// One-byte entry/payload limits are enough for this absence-only probe.
	// No entry or certificate is decoded or copied by this operation.
	journal, err := f.Journal(ctx, number, 1, 1)
	if err != nil {
		return false, err
	}
	selected, found, err := f.RequestLog(ctx, requestID)
	if err != nil || found && selected != number {
		return false, errors.Join(ErrCorrupt, err)
	}
	intent, present, err := journal.readValue(noSQLKey('i', requestID[:]), 40)
	if err != nil {
		return false, err
	}
	if present {
		if len(intent) != 40 {
			return false, ErrCorrupt
		}
		return false, nil
	}
	// A partial tuple is not evidence of absence. Refuse even an oversized
	// orphan without allocating its contents.
	for _, key := range [][]byte{
		noSQLKey('p', requestID[:]), noSQLCompletedKey(requestID), noSQLCompletedDERKey(requestID),
	} {
		_, present, err := journal.readValue(key, 1)
		if err != nil || present {
			return false, errors.Join(ErrCorrupt, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	tx.Cmp(noSQLFamilyTable, noSQLFamilyKey, raw)
	return true, nil
}
