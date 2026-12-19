// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
)

const mtcRevocationPageSize = 8
const maxMTCRevocationRecordBytes = 1 << 20

func (db *DB) forEachMTCRevocation(ctx context.Context,
	visit func(key, wire []byte) error,
) error {
	if db == nil || ctx == nil || visit == nil {
		return errors.New("MTC revocation scan is unavailable")
	}
	var after []byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := db.ListPage(revokedCertsTable, after,
			mtcRevocationPageSize, maxMTCRevocationRecordBytes)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return nil
		}
		if len(entries) > mtcRevocationPageSize {
			return errors.New("MTC revocation page exceeds limit")
		}
		for _, entry := range entries {
			if entry == nil || len(entry.Key) == 0 ||
				len(entry.Key) > 255 || len(entry.Value) == 0 ||
				len(entry.Value) > maxMTCRevocationRecordBytes ||
				len(after) != 0 && bytes.Compare(entry.Key, after) <= 0 {
				return errors.New("MTC revocation page is invalid")
			}
			if err := validateMTCRevocationRow(entry.Key, entry.Value); err != nil {
				return err
			}
			if err := visit(entry.Key, entry.Value); err != nil {
				return err
			}
			after = append(after[:0], entry.Key...)
		}
	}
}

// ForEachMTCRevocation visits validated records without retaining the whole
// SQL revocation table. It stops on the first page, record or callback error.
func (db *DB) ForEachMTCRevocation(ctx context.Context,
	visit func(RevokedCertificateInfo) error,
) error {
	if visit == nil {
		return errors.New("MTC revocation visitor is absent")
	}
	return db.forEachMTCRevocation(ctx, func(_ []byte, wire []byte) error {
		var record RevokedCertificateInfo
		if err := json.Unmarshal(wire, &record); err != nil {
			return err
		}
		return visit(record)
	})
}
