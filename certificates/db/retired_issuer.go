// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"time"

	"github.com/smallstep/nosql"
)

// CheckIssuerRetirement binds retirement to the complete key as well as
// the certificate. Metadata keys are outside the numeric serial namespace.
// The operator must stop all other writers before changing the role.
func (d *DB) CheckIssuerRetirement(cert, spki []byte, retire bool) error {
	if d == nil || d.DB == nil || len(cert) == 0 || len(spki) == 0 {
		return errors.New("issuer register unavailable")
	}
	spkiID := sha256.Sum256(spki)
	certID := sha256.Sum256(cert)
	key := append([]byte("retired-issuer-v1:"), spkiID[:]...)
	check := func() error {
		stored, err := d.GetBounded(certsDataTable, key, sha256.Size)
		if nosql.IsErrNotFound(err) {
			if retire {
				return err
			}
			return nil
		}
		if err != nil || !retire || !bytes.Equal(stored, certID[:]) {
			return errors.New("retired issuer or inconsistent retirement record")
		}
		return nil
	}
	err := check()
	if !retire || !nosql.IsErrNotFound(err) {
		return err
	}
	_, _, err = d.CmpAndSwap(certsDataTable, key, nil, certID[:])
	if err != nil {
		return errors.New("issuer retirement was not confirmed")
	}
	return check()
}

// CheckPublishedRevocations checks a previously verified issuer CRL against
// the original store. Each listed entry requires a bounded read. A restored
// database missing even one published revocation cannot take over the CRL.
func (d *DB) CheckPublishedRevocations(entries []x509.RevocationListEntry) error {
	if d == nil || d.DB == nil {
		return errors.New("issuer revocation register unavailable")
	}
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if entry.SerialNumber == nil || entry.SerialNumber.Sign() <= 0 {
			return errors.New("published revocation has invalid serial")
		}
		serial := entry.SerialNumber.String()
		if seen[serial] {
			return errors.New("published revocation has duplicate serial")
		}
		seen[serial] = true
		data, err := d.GetBounded(revokedCertsTable, []byte(serial), maxMTCRevocationRecordBytes)
		var row RevokedCertificateInfo
		if err != nil || json.Unmarshal(data, &row) != nil || row.Serial != serial ||
			row.ReasonCode != entry.ReasonCode || row.RevokedAt.IsZero() ||
			!row.RevokedAt.Truncate(time.Second).Equal(entry.RevocationTime) {
			return errors.New("published revocation is missing or inconsistent in the issuer store")
		}
	}
	return nil
}
