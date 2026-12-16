// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"encoding/json"
	"errors"
	"strings"

	badgerV1 "github.com/smallstep/nosql/badger/v1"
	badgerV2 "github.com/smallstep/nosql/badger/v2"
	"github.com/smallstep/nosql/bolt"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
	"github.com/smallstep/nosql/postgresql"
)

const classicCRLWriter = "classic"
const mtcCRLWriterPrefix = "mtc:"

var ErrCRLOwnerConflict = errors.New("CRL slot belongs to another issuer")
var ErrCRLConcurrentWrite = errors.New("CRL slot changed during generation")
var errInvalidCRLRecord = errors.New("invalid CRL record or writer")

// persistedCRL keeps the writer in the same atomic value as the CRL itself.
// A record without Writer predates MTC and belongs to the classic writer.
type persistedCRL struct {
	CertificateRevocationListInfo
	Writer string `json:"writer,omitempty"`
}

func (db *DB) readOwnedCRL() (*persistedCRL, []byte, error) {
	if db == nil || db.DB == nil {
		return nil, nil, errInvalidCRLRecord
	}
	raw, err := db.Get(crlTable, crlKey)
	if err != nil {
		return nil, nil, err
	}
	var record persistedCRL
	if err := json.Unmarshal(raw, &record); err != nil ||
		!validCRLWriter(record.Writer) {
		return nil, nil, errInvalidCRLRecord
	}
	return &record, raw, nil
}

func validCRLWriter(writer string) bool {
	return writer == "" || writer == classicCRLWriter ||
		strings.HasPrefix(writer, mtcCRLWriterPrefix) &&
			len(writer) > len(mtcCRLWriterPrefix)
}

func normalizedCRLWriter(writer string) string {
	if writer == "" {
		return classicCRLWriter
	}
	return writer
}

// StoreMTCCRL atomically stores a CRL for one MTC log origin. It refuses
// legacy/classic CRLs and CRLs belonging to any other MTC issuer. The origin
// is the exact, trusted log origin supplied by the issuer, not client input.
func (db *DB) StoreMTCCRL(info *CertificateRevocationListInfo,
	origin string,
) error {
	if origin == "" || strings.Contains(origin, ":") {
		return errInvalidCRLRecord
	}
	if !db.qualifiedCRLOwnership() {
		return ErrNotImplemented
	}
	if continuity := db.mtcSQLContinuity.Load(); continuity != nil {
		return db.storeMTCCRLWithSQLContinuity(continuity, info,
			mtcCRLWriterPrefix+origin)
	}
	if db.authorityFence.Load() != nil {
		return errors.New("MTC SQL CRL continuity is unavailable")
	}
	return db.storeOwnedCRL(info, mtcCRLWriterPrefix+origin)
}

func (db *DB) qualifiedCRLOwnership() bool {
	if db == nil {
		return false
	}
	switch db.DB.(type) {
	case *bolt.DB, *badgerV1.DB, *badgerV2.DB:
		return true
	case *postgresql.DB, *mysql.DB:
		return db.SQLSchemaValidationOnly() && db.authorityFence.Load() != nil
	default:
		return false
	}
}

func (db *DB) storeClassicCRL(info *CertificateRevocationListInfo) error {
	if db != nil && db.authorityFence.Load() != nil {
		return ErrCRLOwnerConflict
	}
	if db.qualifiedCRLOwnership() || db.SQLSchemaValidationOnly() {
		return db.storeOwnedCRL(info, classicCRLWriter)
	}
	prior, _, err := db.readOwnedCRL()
	if err != nil && !database.IsErrNotFound(err) {
		return err
	}
	if prior != nil && normalizedCRLWriter(prior.Writer) != classicCRLWriter {
		return ErrCRLOwnerConflict
	}
	encoded, err := json.Marshal(info)
	if err != nil {
		return err
	}
	return db.Set(crlTable, crlKey, encoded)
}

func (db *DB) storeOwnedCRL(info *CertificateRevocationListInfo,
	writer string,
) error {
	if db == nil || db.DB == nil || info == nil || !validCRLWriter(writer) ||
		writer == "" {
		return errInvalidCRLRecord
	}
	prior, priorRaw, err := db.readOwnedCRL()
	if err != nil && !database.IsErrNotFound(err) {
		return err
	}
	if prior != nil {
		if normalizedCRLWriter(prior.Writer) != writer {
			return ErrCRLOwnerConflict
		}
		if writer != classicCRLWriter && info.Number <= prior.Number {
			return ErrCRLConcurrentWrite
		}
	}
	encoded, err := json.Marshal(persistedCRL{
		CertificateRevocationListInfo: *info,
		Writer:                        writer,
	})
	if err != nil {
		return err
	}
	_, swapped, err := db.CmpAndSwap(crlTable, crlKey, priorRaw, encoded)
	if err != nil {
		return err
	}
	if !swapped {
		return ErrCRLConcurrentWrite
	}
	return nil
}
