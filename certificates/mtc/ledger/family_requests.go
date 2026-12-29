// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"

	"github.com/smallstep/nosql/database"
)

var noSQLFamilyRequests = []byte("mtc_family_requests")

const familyRequestBytes = 1 + 2 + sha256.Size

func familyRequestRecord(number uint16, ref []byte) []byte {
	wire := make([]byte, familyRequestBytes)
	wire[0] = 1
	binary.BigEndian.PutUint16(wire[1:3], number)
	digest := sha256.Sum256(ref)
	copy(wire[3:], digest[:])
	return wire
}

func (f *NoSQLFamily) requestRecord(ctx context.Context, requestID [32]byte) ([]byte, bool, error) {
	if requestID == [32]byte{} {
		return nil, false, ErrCorrupt
	}
	if _, _, err := f.read(ctx); err != nil {
		return nil, false, err
	}
	wire, err := f.reader.GetBoundedContext(ctx, noSQLFamilyRequests, requestID[:], familyRequestBytes)
	if database.IsErrNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(wire) != familyRequestBytes || wire[0] != 1 ||
		binary.BigEndian.Uint16(wire[1:3]) == 0 ||
		binary.BigEndian.Uint16(wire[1:3]) > f.config.Last ||
		bytes.Equal(wire[3:], make([]byte, sha256.Size)) {
		return nil, false, ErrCorrupt
	}
	return wire, true, nil
}

// RequestLog reads the immutable journal selection for one ACME request.
// The binding survives retirement of the transient completion locator. It
// never selects the current journal on a miss and never creates an entry.
// A caller must independently authenticate and authorize the order; a request
// ID or this locator is not a credential or evidence of completed issuance.
func (f *NoSQLFamily) RequestLog(ctx context.Context, requestID [32]byte) (uint16, bool, error) {
	wire, found, err := f.requestRecord(ctx, requestID)
	if err != nil || !found {
		return 0, false, err
	}
	number := binary.BigEndian.Uint16(wire[1:3])
	catalog, _, err := f.read(ctx)
	if err != nil {
		return 0, false, err
	}
	if number > catalog.current {
		return 0, false, ErrCorrupt
	}
	return number, true, nil
}

func (j *NoSQLJournal) checkFamilyACMERef(ref ACMEOrderRef, encoded []byte) error {
	prior, found, err := j.family.requestRecord(context.Background(), ref.RequestID)
	if err != nil {
		return err
	}
	if !found || !bytes.Equal(prior, familyRequestRecord(j.familyNumber, encoded)) {
		return ErrCorrupt
	}
	return nil
}

func (j *NoSQLJournal) addFamilyACMEBinding(tx *database.Tx, ref ACMEOrderRef, encoded []byte) error {
	if err := j.compareFamilyCurrent(tx); err != nil {
		return err
	}
	expected := familyRequestRecord(j.familyNumber, encoded)
	prior, found, err := j.family.requestRecord(context.Background(), ref.RequestID)
	if err != nil {
		return err
	}
	if found && !bytes.Equal(prior, expected) {
		return ErrConflict
	}
	tx.Cmp(noSQLFamilyRequests, ref.RequestID[:], prior)
	if !found {
		tx.Set(noSQLFamilyRequests, ref.RequestID[:], expected)
	}
	return nil
}
