// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql/database"
)

// ExactSLHACMECertificate is the already signed result of one ACME operation.
// The caller verifies its CSR, trust path, order, and one-use signing claim.
// The store owns the copies it makes of every byte slice.
type ExactSLHACMECertificate struct {
	Serial              string
	ProvisionerID       string
	ChainDER            [][]byte
	CertificateDataJSON []byte
}

func validateExactSLHACMECertificate(value ExactSLHACMECertificate) error {
	serial, ok := new(big.Int).SetString(value.Serial, 10)
	if !ok || serial.Sign() <= 0 || serial.BitLen() > 159 ||
		serial.String() != value.Serial || value.ProvisionerID == "" ||
		len(value.ProvisionerID) > 255 ||
		len(value.ChainDER) < 2 ||
		composite.CheckTransportChain(value.ChainDER) != nil ||
		len(value.CertificateDataJSON) == 0 ||
		len(value.CertificateDataJSON) > maxClassicSQLCACertificateDataBytes {
		return errors.New("invalid exact SLH ACME certificate")
	}
	var data CertificateData
	if json.Unmarshal(value.CertificateDataJSON, &data) != nil ||
		data.Provisioner == nil ||
		data.Provisioner.ID != value.ProvisionerID ||
		data.Provisioner.Name == "" || data.Provisioner.Type == "" {
		return errors.New("SLH ACME certificate attribution is invalid")
	}
	canonical, err := json.Marshal(data)
	if err != nil || !bytes.Equal(canonical, value.CertificateDataJSON) {
		return errors.New("SLH ACME certificate attribution is noncanonical")
	}
	issued, err := composite.ParseSLHCertificate(value.ChainDER[0],
		composite.DERLimits{
			MaxBytes: composite.MaxTransportChainDERBytes,
			MaxDepth: 32, MaxElements: 10000,
		})
	if err != nil {
		return errors.New("SLH ACME leaf DER is invalid")
	}
	metadata, err := issued.Metadata()
	if err != nil || metadata.SerialNumber == nil ||
		metadata.SerialNumber.String() != value.Serial {
		return errors.New("SLH ACME serial differs from leaf DER")
	}
	return nil
}

// VerifyExactSLHACMECertificate reads the raw certificate and attribution;
// it never relies on the ordinary X.509 parser supporting the SLH profile.
func (db *DB) VerifyExactSLHACMECertificate(
	ctx context.Context, value ExactSLHACMECertificate,
) error {
	if db == nil || db.DB == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("SLH ACME authority store is unavailable")
	}
	if err := validateExactSLHACMECertificate(value); err != nil {
		return err
	}
	key := []byte(value.Serial)
	for _, item := range []struct {
		table    []byte
		expected []byte
		limit    int
	}{
		{certsTable, value.ChainDER[0], composite.MaxTransportChainDERBytes},
		{certsDataTable, value.CertificateDataJSON,
			maxClassicSQLCACertificateDataBytes},
	} {
		actual, err := db.GetBounded(item.table, key, item.limit)
		if err != nil {
			return errors.New("SLH ACME authority read-back is unavailable")
		}
		if !bytes.Equal(actual, item.expected) {
			return errors.New("SLH ACME authority value differs")
		}
	}
	if db.slhProofCertificateIndex.Load() {
		thumbprint := sha256.Sum256(value.ChainDER[0])
		proof, err := db.GetSLHProofCertificateContext(ctx,
			thumbprint, maxSLHProofStoredValueBytes)
		if err != nil || proof == nil ||
			!bytes.Equal(proof.LeafDER, value.ChainDER[0]) {
			return errors.New("SLH ACME authority proof index is unavailable")
		}
		matched := false
		for _, path := range proof.Chains {
			if path.Origin != SLHProofLocalCertificate ||
				path.ProvisionerID != value.ProvisionerID ||
				len(path.IssuerDER) != len(value.ChainDER)-1 {
				continue
			}
			matches := true
			for index, issuer := range path.IssuerDER {
				matches = matches && bytes.Equal(issuer, value.ChainDER[index+1])
			}
			matched = matched || matches
		}
		if !matched {
			return errors.New("SLH ACME authority proof path differs")
		}
	}
	return nil
}

// EnsureExactSLHACMECertificate creates the raw authority leaf, attribution,
// and optional proof index in one conditional transaction. A repeated call
// succeeds only when exact read-back proves the earlier result. The method
// never signs, replaces a conflicting serial, or infers success from an
// uncertain COMMIT.
func (db *DB) EnsureExactSLHACMECertificate(
	ctx context.Context, value ExactSLHACMECertificate,
) error {
	if db == nil || db.DB == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("SLH ACME authority store is unavailable")
	}
	if err := validateExactSLHACMECertificate(value); err != nil {
		return err
	}
	value.CertificateDataJSON = bytes.Clone(value.CertificateDataJSON)
	value.ChainDER = append([][]byte(nil), value.ChainDER...)
	for index := range value.ChainDER {
		value.ChainDER[index] = bytes.Clone(value.ChainDER[index])
	}
	if err := db.VerifyExactSLHACMECertificate(ctx, value); err == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	key := []byte(value.Serial)
	tx := new(database.Tx)
	tx.Cmp(certsTable, key, nil)
	tx.Cmp(certsDataTable, key, nil)
	tx.Set(certsTable, key, value.ChainDER[0])
	tx.Set(certsDataTable, key, value.CertificateDataJSON)
	if db.slhProofCertificateIndex.Load() {
		db.slhProofCertificateMu.Lock()
		defer db.slhProofCertificateMu.Unlock()
		path := SLHProofIssuerChain{
			IssuerDER:     value.ChainDER[1:],
			ProvisionerID: value.ProvisionerID,
			Origin:        SLHProofLocalCertificate,
		}
		if err := db.appendSLHProofCertificatePath(tx,
			value.ChainDER[0], path); err != nil {
			return err
		}
	}
	writeErr := db.Update(tx)
	readErr := db.VerifyExactSLHACMECertificate(ctx, value)
	if readErr != nil {
		if writeErr != nil {
			return errors.New("SLH ACME authority outcome is uncertain")
		}
		return errors.New("SLH ACME authority read-back is unavailable")
	}
	return nil
}

// CompareExactSLHACMECertificate binds an ACME publication transaction to
// the authority values it just verified. The caller must submit the same Tx
// through this DB's shared physical store. The proof index is compared too
// when it is active, so publication cannot race a changed path.
func (db *DB) CompareExactSLHACMECertificate(ctx context.Context,
	tx *database.Tx, value ExactSLHACMECertificate,
) error {
	if tx == nil || db.VerifyExactSLHACMECertificate(ctx, value) != nil {
		return errors.New("exact SLH ACME authority proof is unavailable")
	}
	serialKey := []byte(value.Serial)
	tx.Cmp(certsTable, serialKey, value.ChainDER[0])
	tx.Cmp(certsDataTable, serialKey, value.CertificateDataJSON)
	if !db.slhProofCertificateIndex.Load() {
		return nil
	}
	thumbprint := sha256.Sum256(value.ChainDER[0])
	path := SLHProofIssuerChain{
		IssuerDER:     value.ChainDER[1:],
		ProvisionerID: value.ProvisionerID,
		Origin:        SLHProofLocalCertificate,
	}
	pathBytes, err := json.Marshal(path)
	if err != nil || len(pathBytes) > maxSLHProofStoredValueBytes {
		return errors.New("SLH ACME proof path is oversized")
	}
	pathDigest := sha256.Sum256(pathBytes)
	if db.activeSLHProofSQLIndex() != nil {
		key := append(bytes.Clone(thumbprint[:]), pathDigest[:]...)
		leaf, err := db.GetBounded(slhProofCertificateTable,
			thumbprint[:], maxSLHProofStoredValueBytes)
		if err != nil || !bytes.Equal(leaf, value.ChainDER[0]) {
			return errors.New("SLH ACME proof leaf differs")
		}
		stored, err := db.GetBounded(slhProofCertificatePathTable,
			key, maxSLHProofStoredValueBytes)
		if err != nil || !bytes.Equal(stored, pathBytes) {
			return errors.New("SLH ACME proof path differs")
		}
		tx.Cmp(slhProofCertificateTable, thumbprint[:], leaf)
		tx.Cmp(slhProofCertificatePathTable, key, stored)
		return nil
	}
	directory, err := db.GetBounded(slhProofCertificateTable,
		thumbprint[:], maxSLHProofStoredValueBytes)
	if err != nil {
		return errors.New("SLH ACME proof directory is unavailable")
	}
	stored, err := db.GetBounded(slhProofCertificatePathTable,
		pathDigest[:], maxSLHProofStoredValueBytes)
	if err != nil || !bytes.Equal(stored, pathBytes) {
		return errors.New("SLH ACME proof path differs")
	}
	tx.Cmp(slhProofCertificateTable, thumbprint[:], directory)
	tx.Cmp(slhProofCertificatePathTable, pathDigest[:], stored)
	return nil
}
