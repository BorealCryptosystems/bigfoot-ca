// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"

	"github.com/google/uuid"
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

// ReadMTCCRLForGeneration obtains the previous CRL number even when a newer
// revocation makes its contents unfit for public distribution. The caller may
// use it only to construct the next CRL, never to answer a validation request.
func (db *DB) ReadMTCCRLForGeneration() (*CertificateRevocationListInfo, error) {
	stored, _, err := db.readOwnedCRL()
	if err != nil {
		return nil, err
	}
	return &stored.CertificateRevocationListInfo, nil
}

func (db *DB) verifyMTCSQLCRLFreshness(stored *persistedCRL) error {
	if db == nil || stored == nil {
		return errInvalidCRLRecord
	}
	controller := db.mtcSQLContinuity.Load()
	if controller == nil {
		if db.SQLSchemaValidationOnly() && db.authorityFence.Load() == nil && normalizedCRLWriter(stored.Writer) == classicCRLWriter {
			// SQL validation-only is shared by both roles. Require positive evidence
			// of the classical role before accepting a CRL without MTC continuity.
			raw, err := db.GetBounded([]byte("bigfoot_authority_role_v1"), []byte("authority"), 4096)
			var role struct {
				Version int    `json:"version"`
				Role    string `json:"role"`
				CAID    []byte `json:"caId"`
			}
			if err == nil && json.Unmarshal(raw, &role) == nil && role.Version == 3 && role.Role == "classic" {
				id, e := uuid.Parse(string(role.CAID))
				if e == nil && id != uuid.Nil && id.String() == string(role.CAID) {
					return nil
				}
			}
		}
		if db.SQLSchemaValidationOnly() || db.authorityFence.Load() != nil {
			return errors.New("MTC SQL CRL continuity is unavailable")
		}
		return nil
	}
	wire, err := db.GetBounded(controller.bucket, controller.key,
		maxMTCSQLContinuityRowBytes)
	if err != nil {
		return errors.New("MTC SQL CRL continuity row is unavailable")
	}
	var current ledger.SQLContinuityState
	if json.Unmarshal(wire, &current) != nil {
		return errors.New("MTC SQL CRL continuity row is invalid")
	}
	canonical, err := ledger.SQLContinuityWire(current)
	if err != nil || !bytes.Equal(wire, canonical) {
		return errors.New("MTC SQL CRL continuity version is unsupported")
	}
	if stored.Writer != mtcCRLWriterPrefix+controller.origin ||
		stored.Number != current.CRLNumber ||
		sha256.Sum256(stored.DER) != current.CRLDigest ||
		current.CRLRevocationDigest != current.RevocationDigest {
		return errors.New("MTC SQL CRL does not cover current revocations")
	}
	now, err := db.ServerNow(context.Background())
	if err != nil || now.IsZero() || !stored.ExpiresAt.After(now) {
		return errors.New("MTC SQL CRL has expired or SQL clock is unavailable")
	}
	return nil
}

func (db *DB) readOwnedCRL() (*persistedCRL, []byte, error) {
	if db == nil || db.DB == nil {
		return nil, nil, errInvalidCRLRecord
	}
	if db.authorityFence.Load() != nil {
		return db.readMTCSQLCRL()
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
	if db.mtcSQLContinuity.Load() != nil {
		return errors.New("MTC SQL CRL requires a revocation snapshot")
	}
	if db.authorityFence.Load() != nil {
		return errors.New("MTC SQL CRL continuity is unavailable")
	}
	return db.storeOwnedCRL(info, mtcCRLWriterPrefix+origin)
}

// MTCCRLRevocationSnapshot returns the full revocation-set digest before CRL
// construction. A SQL CRL writer must pass it back to the atomic store so a
// concurrent revocation cannot be omitted from a newly published CRL.
func (db *DB) MTCCRLRevocationSnapshot(ctx context.Context) (
	[sha256.Size]byte, bool, error,
) {
	if db == nil || ctx == nil || ctx.Err() != nil {
		return [sha256.Size]byte{}, false, errInvalidCRLRecord
	}
	controller := db.mtcSQLContinuity.Load()
	if controller == nil {
		if db.authorityFence.Load() != nil {
			return [sha256.Size]byte{}, false,
				errors.New("MTC SQL CRL continuity is unavailable")
		}
		return [sha256.Size]byte{}, false, nil
	}
	controller.mu.Lock()
	defer controller.mu.Unlock()
	if !controller.ready || db.AuthorityFenceHealth() != nil {
		return [sha256.Size]byte{}, true,
			errors.New("MTC SQL CRL owner is unavailable")
	}
	actual, err := db.mtcRevocationDigestContext(ctx, nil, nil)
	if err != nil {
		return [sha256.Size]byte{}, true, err
	}
	if actual != controller.state.RevocationDigest {
		controller.ready = false
		return [sha256.Size]byte{}, true,
			errors.New("MTC SQL revocation snapshot differs from continuity")
	}
	return actual, true, nil
}

// StoreMTCCRLWithSnapshot commits the signed CRL only if the revocation set
// has not changed since it was assembled. It has no fallback to an unguarded
// SQL write or an older CRL.
func (db *DB) StoreMTCCRLWithSnapshot(
	ctx context.Context, info *CertificateRevocationListInfo, origin string,
	snapshot [sha256.Size]byte,
) error {
	if db == nil || ctx == nil || ctx.Err() != nil ||
		origin == "" || strings.Contains(origin, ":") ||
		!db.qualifiedCRLOwnership() {
		return errInvalidCRLRecord
	}
	controller := db.mtcSQLContinuity.Load()
	if controller == nil {
		return errors.New("MTC SQL CRL continuity is unavailable")
	}
	return db.storeMTCCRLWithSQLContinuity(ctx, controller, info,
		mtcCRLWriterPrefix+origin, snapshot)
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

// ReadClassicCRLBounded observes the same slot as GetCRL without loading
// arbitrarily large legacy values. It cannot be used for an MTC writer.
func (db *DB) ReadClassicCRLBounded() (*CertificateRevocationListInfo, error) {
	if db == nil || db.authorityFence.Load() != nil || db.mtcSQLContinuity.Load() != nil {
		return nil, ErrCRLOwnerConflict
	}
	raw, e := db.GetBounded(crlTable, crlKey, database.MaxBoundedGetValueBytes)
	if e != nil {
		return nil, e
	}
	var record persistedCRL
	if json.Unmarshal(raw, &record) != nil || normalizedCRLWriter(record.Writer) != classicCRLWriter {
		return nil, errInvalidCRLRecord
	}
	if e = db.verifyMTCSQLCRLFreshness(&record); e != nil {
		return nil, e
	}
	return &record.CertificateRevocationListInfo, nil
}
