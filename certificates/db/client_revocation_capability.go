// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/x509"
	"errors"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// CanCheckClientRevocation requires a nosql durable store with bounded reads.
// Drivers without the declared transaction capability fail closed.
func (db *DB) CanCheckClientRevocation() bool {
	if db == nil {
		return false
	}
	scope := database.ScopeOf(db.DB)
	return scope == database.ExclusiveFileTransactions || scope == database.SharedTransactions
}

// HasExactIssuedClientCertificate binds a TLS leaf to the DER bytes already
// persisted by this CA. The bounded read rejects oversized or corrupt store
// values before they can be copied into the request process.
func (db *DB) HasExactIssuedClientCertificate(cert *x509.Certificate) (bool, error) {
	if !db.CanCheckClientRevocation() || cert == nil ||
		cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 ||
		len(cert.Raw) == 0 || len(cert.Raw) > database.MaxBoundedGetValueBytes {
		return false, errors.New("invalid strict HTTPS client certificate")
	}
	stored, err := db.GetBounded(certsTable,
		[]byte(cert.SerialNumber.String()), database.MaxBoundedGetValueBytes)
	if err != nil {
		return false, errors.New("strict HTTPS client certificate is not recorded")
	}
	return bytes.Equal(stored, cert.Raw), nil
}

// IsClientCertificateRevoked checks only the CA's durable revocation table.
// A missing serial means active; an oversized row or storage failure never
// becomes a successful authentication decision.
func (db *DB) IsClientCertificateRevoked(serial string) (bool, error) {
	if !db.CanCheckClientRevocation() || serial == "" {
		return false, errors.New("strict HTTPS client revocation store is unavailable")
	}
	_, err := db.GetBounded(revokedCertsTable, []byte(serial),
		database.MaxBoundedGetValueBytes)
	if nosql.IsErrNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("strict HTTPS client revocation lookup failed")
	}
	return true, nil
}
