// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/mysql"
	"github.com/smallstep/nosql/postgresql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// The JSON envelope contains a base64 DER value. The DER bound leaves 1024
// bytes for the fixed metadata and the validated MTC log origin.
const MaxMTCCRLDERBytes = certificate.MaxSQLCRLDERBytes
const maxMTCStoredCRLBytes = 4 << 20
const mtcStoredCRLWarningBytes = 3 << 20

// MTCSQLCRLValueRequirement is the persisted MTC CRL envelope bound.
func MTCSQLCRLValueRequirement() SQLValueRequirement {
	return SQLValueRequirement{
		Table:         append([]byte(nil), crlTable...),
		RequiredBytes: maxMTCStoredCRLBytes,
	}
}

var errMTCCRLSize = errors.New("MTC CRL exceeds its SQL storage limit")

func validateMTCCRLMetadata(info *CertificateRevocationListInfo) error {
	if info == nil || info.Number < 0 || len(info.DER) == 0 ||
		len(info.DER) > MaxMTCCRLDERBytes {
		return errInvalidCRLRecord
	}
	list, err := x509.ParseRevocationList(info.DER)
	if err != nil || list.Number == nil || !list.Number.IsInt64() ||
		list.Number.Sign() < 0 ||
		list.Number.Int64() != info.Number ||
		list.NextUpdate.IsZero() || !list.NextUpdate.After(list.ThisUpdate) ||
		!list.NextUpdate.Equal(info.ExpiresAt) {
		return errInvalidCRLRecord
	}
	return nil
}

func validateMTCCRLWire(raw []byte) (*persistedCRL, error) {
	if len(raw) == 0 || len(raw) > maxMTCStoredCRLBytes {
		return nil, errMTCCRLSize
	}
	var record persistedCRL
	if err := json.Unmarshal(raw, &record); err != nil ||
		!strings.HasPrefix(record.Writer, mtcCRLWriterPrefix) ||
		!validCRLWriter(record.Writer) ||
		record.Number < 0 || len(record.DER) == 0 {
		return nil, errInvalidCRLRecord
	}
	if len(record.DER) > MaxMTCCRLDERBytes {
		return nil, errMTCCRLSize
	}
	if err := validateMTCCRLMetadata(&record.CertificateRevocationListInfo); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, errInvalidCRLRecord
	}
	return &record, nil
}

// readMTCSQLCRL bounds a database value before it crosses into Go memory.
// The classic authority keeps its separate CRL storage contract.
func (db *DB) readMTCSQLCRL() (*persistedCRL, []byte, error) {
	if db == nil || db.DB == nil {
		return nil, nil, errors.New("MTC SQL CRL store is unavailable")
	}
	switch db.DB.(type) {
	case *mysql.DB, *postgresql.DB:
	default:
		return nil, nil, errors.New("MTC SQL CRL needs PostgreSQL or MySQL")
	}
	raw, err := db.GetBounded(crlTable, crlKey, maxMTCStoredCRLBytes)
	if err != nil {
		return nil, nil, err
	}
	record, err := validateMTCCRLWire(raw)
	if err != nil {
		return nil, nil, err
	}
	return record, raw, nil
}

func marshalMTCSQLCRL(info *CertificateRevocationListInfo,
	writer string,
) ([]byte, error) {
	if info == nil || len(info.DER) == 0 ||
		len(info.DER) > MaxMTCCRLDERBytes ||
		!validCRLWriter(writer) || writer == classicCRLWriter ||
		writer == "" {
		return nil, errMTCCRLSize
	}
	if err := validateMTCCRLMetadata(info); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(persistedCRL{
		CertificateRevocationListInfo: *info,
		Writer:                        writer,
	})
	if err != nil {
		return nil, err
	}
	if len(encoded) > maxMTCStoredCRLBytes {
		return nil, errMTCCRLSize
	}
	return encoded, nil
}

// EnsureMTCSQLCRLCapacity runs without DDL on a service handle. An offline
// initialization handle may enlarge only the CRL value column. A previous
// oversized or noncanonical record is refused for explicit repair.
func (db *DB) EnsureMTCSQLCRLCapacity(configuredDERBytes int,
	migrate bool,
) error {
	if configuredDERBytes < 0 ||
		configuredDERBytes > MaxMTCCRLDERBytes {
		return fmt.Errorf("MTC CRL maxCRLBytes must not exceed %d bytes",
			MaxMTCCRLDERBytes)
	}
	requirement := MTCSQLCRLValueRequirement()
	if err := db.EnsureClassicSQLValueCapacity(requirement.Table,
		requirement.RequiredBytes, migrate); err != nil {
		return err
	}
	if err := db.VerifyACMESQLTransportCapacity(maxMTCStoredCRLBytes); err != nil {
		return err
	}
	prior, _, err := db.readMTCSQLCRL()
	if err != nil && !database.IsErrNotFound(err) {
		return err
	}
	if prior != nil && configuredDERBytes > 0 &&
		len(prior.DER) > configuredDERBytes {
		return fmt.Errorf("existing MTC CRL exceeds configured maxCRLBytes %d",
			configuredDERBytes)
	}
	limiter, ok := db.DB.(interface{ EnableBoundedMTCCRLUpdates() })
	if !ok {
		return errors.New("MTC SQL CRL compare limit is unavailable")
	}
	limiter.EnableBoundedMTCCRLUpdates()
	return nil
}
