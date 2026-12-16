// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/smallstep/nosql/database"
)

// createSQLCertificate keeps the certificate and serial index in the same
// transaction. A conflicting serial cannot leave an unindexed certificate.
func (db *DB) createSQLCertificate(ctx context.Context,
	record *dbCert, serial string,
) error {
	if ctx == nil || ctx.Err() != nil || record == nil ||
		record.ID == "" || serial == "" {
		return errors.New("ACME certificate creation was cancelled or invalid")
	}
	encodedCert, err := json.Marshal(record)
	if err != nil {
		return err
	}
	encodedSerial, err := json.Marshal(&dbSerial{
		Serial: serial, CertificateID: record.ID,
	})
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(certTable, []byte(record.ID), nil)
	tx.Cmp(certBySerialTable, []byte(serial), nil)
	tx.Set(certTable, []byte(record.ID), encodedCert)
	tx.Set(certBySerialTable, []byte(serial), encodedSerial)
	if err := db.db.Update(tx); err != nil {
		if errors.Is(err, database.ErrCompareFailed) {
			return errors.New("ACME certificate or serial is already occupied")
		}
		return fmt.Errorf("ACME certificate storage outcome is uncertain: %w", err)
	}
	return nil
}
