// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// EnsureExactMTCCertificate stores one already verified MTC leaf and its
// original ACME attribution on shared SQL. A concurrent different value for
// the serial is never overwritten. A lost COMMIT is resolved only by exact
// bounded read-back; this method never signs or authorizes issuance.
func (db *DB) EnsureExactMTCCertificate(ctx context.Context,
	provider provisioner.Interface, leaf *x509.Certificate,
) error {
	if db == nil || db.DB == nil || ctx == nil || ctx.Err() != nil ||
		!db.SQLSchemaValidationOnly() || provider == nil ||
		provider.GetID() == "" || provider.GetName() == "" ||
		provider.GetType() != provisioner.TypeACME ||
		leaf == nil || leaf.SerialNumber == nil ||
		leaf.SerialNumber.Sign() <= 0 ||
		len(leaf.Raw) == 0 ||
		len(leaf.Raw) > composite.MaxTransportChainDERBytes ||
		db.slhProofCertificateIndex.Load() {
		return errors.New("exact MTC authority certificate is unavailable")
	}
	if err := db.AuthorityFenceHealth(); err != nil {
		return err
	}
	parsed, err := x509.ParseCertificate(leaf.Raw)
	if err != nil || parsed.SerialNumber == nil ||
		parsed.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		return errors.New("exact MTC authority DER differs from certificate")
	}
	data := &CertificateData{Provisioner: &ProvisionerData{
		ID: provider.GetID(), Name: provider.GetName(),
		Type: provider.GetType().String(),
	}}
	if ra, ok := provider.(raProvisioner); ok {
		data.RaInfo = ra.RAInfo()
	}
	meta, err := json.Marshal(data)
	if err != nil || len(meta) == 0 ||
		len(meta) > maxClassicSQLCACertificateDataBytes {
		return errors.New("exact MTC authority attribution is oversized")
	}
	key := []byte(leaf.SerialNumber.String())
	if err := db.verifyExactMTCCertificate(key, leaf.Raw, meta); err == nil {
		return nil
	}
	for _, value := range []struct {
		table []byte
		limit int
	}{
		{certsTable, composite.MaxTransportChainDERBytes},
		{certsDataTable, maxClassicSQLCACertificateDataBytes},
	} {
		_, err := db.GetBounded(value.table, key, value.limit)
		if err == nil {
			return errors.New("MTC authority serial already has a different value")
		}
		if !nosql.IsErrNotFound(err) {
			return errors.New("MTC authority serial state is unavailable")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(certsTable, key, nil)
	tx.Cmp(certsDataTable, key, nil)
	tx.Set(certsTable, key, bytes.Clone(leaf.Raw))
	tx.Set(certsDataTable, key, meta)
	writeErr := db.Update(tx)
	readErr := db.verifyExactMTCCertificate(key, leaf.Raw, meta)
	if readErr != nil {
		if writeErr != nil {
			return errors.New("exact MTC authority outcome is uncertain")
		}
		return readErr
	}
	return nil
}

func (db *DB) verifyExactMTCCertificate(key, der, meta []byte) error {
	if db == nil || len(key) == 0 || len(der) == 0 || len(meta) == 0 {
		return errors.New("invalid exact MTC authority identity")
	}
	for _, value := range []struct {
		table    []byte
		expected []byte
		limit    int
	}{
		{certsTable, der, composite.MaxTransportChainDERBytes},
		{certsDataTable, meta, maxClassicSQLCACertificateDataBytes},
	} {
		stored, err := db.GetBounded(value.table, key, value.limit)
		if nosql.IsErrNotFound(err) {
			return errors.New("exact MTC authority certificate is absent")
		}
		if err != nil || !bytes.Equal(stored, value.expected) {
			return errors.New("exact MTC authority certificate differs")
		}
	}
	return nil
}

// CompareExactMTCCertificateTx binds an ACME order transition to the exact
// authority leaf and its ACME attribution. The caller executes the returned
// comparisons through the same shared SQL store.
func (db *DB) CompareExactMTCCertificateTx(tx *database.Tx,
	serial string, der []byte, provisionerID string,
) error {
	if db == nil || db.DB == nil || tx == nil ||
		!db.SQLSchemaValidationOnly() || serial == "" ||
		len(der) == 0 ||
		len(der) > composite.MaxTransportChainDERBytes ||
		provisionerID == "" {
		return errors.New("exact MTC authority comparison is unavailable")
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil || parsed.SerialNumber == nil ||
		parsed.SerialNumber.String() != serial {
		return errors.New("exact MTC authority serial differs from DER")
	}
	key := []byte(serial)
	stored, err := db.GetBounded(certsTable, key,
		composite.MaxTransportChainDERBytes)
	if err != nil || !bytes.Equal(stored, der) {
		return errors.New("exact MTC authority DER differs")
	}
	meta, err := db.GetBounded(certsDataTable, key,
		maxClassicSQLCACertificateDataBytes)
	if err != nil {
		return errors.New("exact MTC authority attribution is unavailable")
	}
	var data CertificateData
	if json.Unmarshal(meta, &data) != nil || data.Provisioner == nil ||
		data.Provisioner.ID != provisionerID ||
		data.Provisioner.Name == "" ||
		data.Provisioner.Type != provisioner.TypeACME.String() {
		return errors.New("exact MTC authority attribution differs")
	}
	canonical, err := json.Marshal(data)
	if err != nil || !bytes.Equal(canonical, meta) {
		return errors.New("exact MTC authority attribution is noncanonical")
	}
	tx.Cmp(certsTable, key, stored)
	tx.Cmp(certsDataTable, key, meta)
	return nil
}
