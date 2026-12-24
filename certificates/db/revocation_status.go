// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// VerifyExistingIssuerRole checks retirement without creating the durable
// transition. A maintenance command must never retire an active issuer.
func (d *DB) VerifyExistingIssuerRole(issuer *x509.Certificate, retired bool) error {
	if d == nil || issuer == nil || len(issuer.RawSubjectPublicKeyInfo) == 0 {
		return errors.New("missing issuer")
	}
	id := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	key := append([]byte("retired-issuer-v1:"), id[:]...)
	stored, err := d.GetBounded(certsDataTable, key, sha256.Size)
	if !retired && nosql.IsErrNotFound(err) {
		return nil
	}
	expected := sha256.Sum256(issuer.Raw)
	if !retired || err != nil || !bytes.Equal(stored, expected[:]) {
		return errors.New("issuer retirement record mismatch")
	}
	return nil
}

// RevocationRecords reads existing classic records without provisioning any
// tables. A missing issuance row alongside a revocation is not "not found".
func (d *DB) RevocationRecords(serial string) (*x509.Certificate, *RevokedCertificateInfo, error) {
	invalid := errors.New("unavailable or inconsistent revocation records")
	if !d.CanCheckClientRevocation() || serial == "" || len(serial) > 49 {
		return nil, nil, invalid
	}
	raw, certErr := d.GetBounded(certsTable, []byte(serial), database.MaxBoundedGetValueBytes)
	row, rowErr := d.GetBounded(revokedCertsTable, []byte(serial), maxMTCRevocationRecordBytes)
	if nosql.IsErrNotFound(certErr) && nosql.IsErrNotFound(rowErr) {
		return nil, nil, nil
	}
	if certErr != nil {
		return nil, nil, invalid
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil || cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 || cert.SerialNumber.String() != serial {
		return nil, nil, invalid
	}
	if nosql.IsErrNotFound(rowErr) {
		return cert, nil, nil
	}
	var record RevokedCertificateInfo
	if rowErr != nil || json.Unmarshal(row, &record) != nil || record.Serial != serial || record.RevokedAt.IsZero() {
		return nil, nil, invalid
	}
	return cert, &record, nil
}
