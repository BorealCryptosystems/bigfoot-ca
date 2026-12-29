// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/smallstep/nosql/database"
)

// ErrIncompleteCompletion identifies a closed log whose unfinished issuance
// still needs its historical signer. It does not authorize retrying an append.
var ErrIncompleteCompletion = errors.New("mtc ledger: closed journal has unfinished issuance")

const completionInspectionPage = 64

// CheckClosedCompletions checks each immutable issuance in closed journals,
// using bounded pages and no signing or writes. All writers must be stopped.
// A completed tuple must match its TBS and serial; an uncompleted request is
// clear only after leaf expiry. An ACME reservation rejected before append
// has no issuance in this scan. Missing completion-queue locators never
// establish success for a request that was appended.
// This is an operational preflight, not certificate or client-policy validation.
func (f *NoSQLFamily) CheckClosedCompletions(ctx context.Context, now time.Time,
	maxEntryBytes, maxPayloadBytes int,
) error {
	if now.IsZero() || now.Unix() <= 0 {
		return ErrCorrupt
	}
	catalog, initial, err := f.read(ctx)
	if err != nil {
		return err
	}
	for number := uint16(1); number < catalog.current; number++ {
		journal, err := f.Journal(ctx, number, maxEntryBytes, maxPayloadBytes)
		if err != nil {
			return err
		}
		scope, err := f.scope(ctx, number)
		if err != nil {
			return err
		}
		head, err := journal.State()
		if err != nil {
			return err
		}
		var inspected uint64
		cursor := []byte{'i'}
		for {
			var rows []*database.Entry
			err := scope.ScanRangeContext(ctx, noSQLJournalTable, database.RangeOptions{
				First: cursor, Last: []byte{'j'}, Limit: completionInspectionPage, MaxValueBytes: 40,
			}, func(row *database.Entry) error {
				if row == nil || len(row.Key) != 33 || row.Key[0] != 'i' || len(row.Value) != 40 {
					return ErrCorrupt
				}
				rows = append(rows, &database.Entry{Key: bytes.Clone(row.Key), Value: bytes.Clone(row.Value)})
				return nil
			})
			if err != nil {
				return err
			}
			for _, row := range rows {
				inspected++
				if inspected > head.Size {
					return ErrCorrupt
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				var request [32]byte
				copy(request[:], row.Key[1:])
				if err := journal.checkFinishedIssuance(request, now); err != nil {
					return fmt.Errorf("closed journal %d entry %d: %w", number, binary.BigEndian.Uint64(row.Value[:8]), err)
				}
			}
			if len(rows) < completionInspectionPage {
				break
			}
			cursor = append(bytes.Clone(rows[len(rows)-1].Key), 0)
		}
		if inspected != head.Size {
			return ErrCorrupt
		}
	}
	_, current, err := f.read(ctx)
	if err != nil || !bytes.Equal(initial, current) {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

func (j *NoSQLJournal) checkFinishedIssuance(request [32]byte, now time.Time) error {
	index, entry, tbs, found, err := j.LookupIssuance(request, j.maxEntryBytes, j.maxPayloadBytes)
	if err != nil || !found {
		return errors.Join(ErrCorrupt, err)
	}
	expected, err := certificate.EntryFromTBS(tbs, nil)
	if err != nil || !bytes.Equal(expected, entry) {
		return errors.Join(ErrCorrupt, err)
	}
	der, completed, err := j.CompletedCertificate(request, j.maxPayloadBytes)
	if err != nil {
		return err
	}
	serial := uint64(j.familyNumber)<<48 | index
	if completed {
		parsed, err := x509.ParseCertificate(der)
		if err != nil || parsed.SerialNumber == nil || !parsed.SerialNumber.IsUint64() ||
			parsed.SerialNumber.Uint64() != serial || !bytes.Equal(parsed.RawTBSCertificate, tbs) {
			return errors.Join(ErrCorrupt, err)
		}
		return nil
	}
	// Absence of the serial marker must not hide a partial completion tuple.
	for _, key := range [][]byte{noSQLCompletedDERKey(request), noSQLCompletedSerialKey(serial)} {
		_, found, err := j.readValue(key, j.maxPayloadBytes)
		if err != nil || found {
			return errors.Join(ErrCorrupt, err)
		}
	}
	expires, err := certificate.EntryExpiry(entry)
	if err != nil || expires <= 0 {
		return errors.Join(ErrCorrupt, err)
	}
	if now.After(time.Unix(expires, 0)) {
		return nil
	}
	return ErrIncompleteCompletion
}
