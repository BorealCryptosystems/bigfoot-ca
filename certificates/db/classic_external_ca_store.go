// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/nosql/database"
)

var classicExternalCACertificatesTable = []byte("classic_external_ca_certificates_v1")

const maxClassicExternalCARecordBytes = 1 << 20

// ClassicExternalCACertificate is the exact observed response and attribution
// of one native CAS operation. The registry makes CA persistence verifiable
// independently of the ACME order's mutable state.
type ClassicExternalCACertificate struct {
	OrderID             string   `json:"orderId"`
	AccountID           string   `json:"accountId"`
	ProvisionerID       string   `json:"provisionerId"`
	OperationID         string   `json:"operationId"`
	CSRHash             [32]byte `json:"csrHash"`
	IntentDigest        [32]byte `json:"intentDigest"`
	Serial              string   `json:"serial"`
	IssuerFingerprint   [32]byte `json:"issuerFingerprint"`
	ChainDER            [][]byte `json:"chainDer"`
	CertificateDataJSON []byte   `json:"certificateDataJson"`
}

func cloneClassicExternalCAResult(value ClassicExternalCACertificate) ClassicExternalCACertificate {
	value.CertificateDataJSON = bytes.Clone(value.CertificateDataJSON)
	value.ChainDER = append([][]byte(nil), value.ChainDER...)
	for index, der := range value.ChainDER {
		value.ChainDER[index] = bytes.Clone(der)
	}
	return value
}

func encodeClassicExternalCARecord(value ClassicExternalCACertificate) ([]byte, error) {
	serial, ok := new(big.Int).SetString(value.Serial, 10)
	if !ok || serial.Sign() <= 0 || serial.BitLen() > 159 ||
		serial.String() != value.Serial ||
		value.OrderID == "" || value.AccountID == "" ||
		value.ProvisionerID == "" || value.OperationID == "" ||
		value.CSRHash == [32]byte{} || value.IntentDigest == [32]byte{} ||
		value.IssuerFingerprint == [32]byte{} ||
		composite.CheckTransportChain(value.ChainDER) != nil ||
		len(value.CertificateDataJSON) == 0 ||
		len(value.CertificateDataJSON) > maxClassicSQLCACertificateDataBytes {
		return nil, errors.New("invalid external CA certificate")
	}
	wire, err := json.Marshal(value)
	if err != nil || len(wire) > maxClassicExternalCARecordBytes {
		return nil, errors.New("external CA certificate record exceeds limit")
	}
	return wire, nil
}

func (db *DB) verifyClassicExternalCABytes(value ClassicExternalCACertificate,
	wire []byte,
) error {
	if db == nil || db.DB == nil {
		return errors.New("external CA store is unavailable")
	}
	key := []byte(value.Serial)
	for _, entry := range []struct {
		table    []byte
		expected []byte
		limit    int
	}{
		{classicExternalCACertificatesTable, wire,
			maxClassicExternalCARecordBytes},
		{certsTable, value.ChainDER[0], composite.MaxTransportChainDERBytes},
		{certsDataTable, value.CertificateDataJSON,
			maxClassicSQLCACertificateDataBytes},
	} {
		actual, err := db.GetBounded(entry.table, key, entry.limit)
		if err != nil {
			return fmt.Errorf("external CA read-back failed: %w", err)
		}
		if !bytes.Equal(actual, entry.expected) {
			return errors.New("external CA read-back differs")
		}
	}
	return nil
}

func (db *DB) VerifyClassicExternalCertificate(
	value ClassicExternalCACertificate,
) error {
	value = cloneClassicExternalCAResult(value)
	wire, err := encodeClassicExternalCARecord(value)
	if err != nil {
		return err
	}
	return db.verifyClassicExternalCABytes(value, wire)
}

// StoreClassicExternalCertificate atomically stores the observed response,
// leaf and attribution by its provider-assigned serial. A lost response can
// be retried only with the identical durable result; it never calls the CAS.
func (db *DB) StoreClassicExternalCertificate(
	value ClassicExternalCACertificate,
) error {
	value = cloneClassicExternalCAResult(value)
	wire, err := encodeClassicExternalCARecord(value)
	if err != nil {
		return err
	}
	if db == nil || db.DB == nil {
		return errors.New("external CA store is unavailable")
	}
	key := []byte(value.Serial)
	tx := new(database.Tx)
	for _, table := range [][]byte{
		classicExternalCACertificatesTable, certsTable, certsDataTable,
	} {
		tx.Cmp(table, key, nil)
	}
	tx.Set(classicExternalCACertificatesTable, key, wire)
	tx.Set(certsTable, key, bytes.Clone(value.ChainDER[0]))
	tx.Set(certsDataTable, key, bytes.Clone(value.CertificateDataJSON))
	writeErr := db.Update(tx)
	readErr := db.verifyClassicExternalCABytes(value, wire)
	if readErr != nil {
		if writeErr != nil {
			return fmt.Errorf("external CA store effect is uncertain: %w; read-back: %v",
				writeErr, readErr)
		}
		return readErr
	}
	return nil
}

// ClassicExternalCARecordDigest identifies the exact registry value. It is
// useful only after VerifyClassicExternalCertificate succeeds.
func ClassicExternalCARecordDigest(value ClassicExternalCACertificate) (
	[sha256.Size]byte, error,
) {
	value = cloneClassicExternalCAResult(value)
	wire, err := encodeClassicExternalCARecord(value)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(wire), nil
}
