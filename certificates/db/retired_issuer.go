// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"errors"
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
