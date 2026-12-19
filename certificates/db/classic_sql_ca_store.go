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

var classicSQLCACertificatesTable = []byte("classic_sql_ca_certificates_v1")

const maxClassicSQLCARecordBytes = 1 << 20
const maxClassicSQLCACertificateDataBytes = 4 << 10

// ClassicSQLCACertificate binds the exact issued chain and provisioner
// attribution to an ACME result before the order can be published as valid.
// Its caller must cryptographically validate the signed result before storing.
type ClassicSQLCACertificate struct {
	OrderID             string   `json:"orderId"`
	AccountID           string   `json:"accountId"`
	ProvisionerID       string   `json:"provisionerId"`
	CSRHash             [32]byte `json:"csrHash"`
	IssuerFingerprint   [32]byte `json:"issuerFingerprint"`
	Serial              string   `json:"serial"`
	IntentDigest        [32]byte `json:"intentDigest"`
	ChainDER            [][]byte `json:"chainDer"`
	CertificateDataJSON []byte   `json:"certificateDataJson"`
}

func cloneClassicSQLCACertificate(result ClassicSQLCACertificate) ClassicSQLCACertificate {
	result.CertificateDataJSON = bytes.Clone(result.CertificateDataJSON)
	result.ChainDER = append([][]byte(nil), result.ChainDER...)
	for index := range result.ChainDER {
		result.ChainDER[index] = bytes.Clone(result.ChainDER[index])
	}
	return result
}

func encodeClassicSQLCARecord(result ClassicSQLCACertificate) ([]byte, error) {
	serial, ok := new(big.Int).SetString(result.Serial, 10)
	if result.OrderID == "" || result.AccountID == "" || result.ProvisionerID == "" ||
		!ok || serial.Sign() <= 0 || serial.BitLen() > 159 ||
		serial.String() != result.Serial || result.CSRHash == [32]byte{} ||
		result.IssuerFingerprint == [32]byte{} || result.IntentDigest == [32]byte{} ||
		len(result.ChainDER) < 2 ||
		composite.CheckTransportChain(result.ChainDER) != nil ||
		len(result.CertificateDataJSON) == 0 ||
		len(result.CertificateDataJSON) > maxClassicSQLCACertificateDataBytes {
		return nil, errors.New("invalid classic SQL CA certificate")
	}
	encoded, err := json.Marshal(ClassicSQLCACertificate{
		OrderID:             result.OrderID,
		AccountID:           result.AccountID,
		ProvisionerID:       result.ProvisionerID,
		CSRHash:             result.CSRHash,
		IssuerFingerprint:   result.IssuerFingerprint,
		Serial:              result.Serial,
		IntentDigest:        result.IntentDigest,
		ChainDER:            result.ChainDER,
		CertificateDataJSON: result.CertificateDataJSON,
	})
	if err != nil || len(encoded) > maxClassicSQLCARecordBytes {
		return nil, errors.New("classic SQL CA certificate record exceeds its bound")
	}
	return encoded, nil
}

// VerifyClassicSQLCertificate compares the exact registry, leaf and
// attribution bytes against a recovered, cryptographically validated result.
// A missing or unreadable value is an error, never evidence of absence.
func (db *DB) VerifyClassicSQLCertificate(result ClassicSQLCACertificate) error {
	result = cloneClassicSQLCACertificate(result)
	encoded, err := encodeClassicSQLCARecord(result)
	if err != nil {
		return err
	}
	return db.verifyClassicSQLCertificateBytes(result, encoded)
}

func (db *DB) verifyClassicSQLCertificateBytes(result ClassicSQLCACertificate,
	encoded []byte,
) error {
	if db == nil || db.DB == nil {
		return errors.New("classic SQL CA store is unavailable")
	}
	key := []byte(result.Serial)
	for _, entry := range []struct {
		table    []byte
		expected []byte
		maxBytes int
	}{
		{classicSQLCACertificatesTable, encoded, maxClassicSQLCARecordBytes},
		{certsTable, result.ChainDER[0], composite.MaxTransportChainDERBytes},
		{certsDataTable, result.CertificateDataJSON, maxClassicSQLCACertificateDataBytes},
	} {
		actual, err := db.GetBounded(entry.table, key, entry.maxBytes)
		if err != nil {
			return fmt.Errorf("classic SQL CA certificate read-back failed: %w", err)
		}
		if !bytes.Equal(actual, entry.expected) {
			return errors.New("classic SQL CA certificate read-back differs")
		}
	}
	return nil
}

// StoreClassicSQLCertificate atomically reserves the serial in the CA
// registry and the Step-CA leaf/attribution tables. It can be repeated after
// a lost response only with the same recovered result. The caller must not
// mutate result's slices during this call. The method snapshots the slices,
// and a successful return includes an exact read-back of all durable values.
func (db *DB) StoreClassicSQLCertificate(result ClassicSQLCACertificate) error {
	result = cloneClassicSQLCACertificate(result)
	encoded, err := encodeClassicSQLCARecord(result)
	if err != nil {
		return err
	}
	if db == nil || db.DB == nil {
		return errors.New("classic SQL CA store is unavailable")
	}
	key := []byte(result.Serial)
	tx := new(database.Tx)
	for _, table := range [][]byte{
		classicSQLCACertificatesTable, certsTable, certsDataTable,
	} {
		tx.Cmp(table, key, nil)
	}
	tx.Set(classicSQLCACertificatesTable, key, encoded)
	tx.Set(certsTable, key, bytes.Clone(result.ChainDER[0]))
	tx.Set(certsDataTable, key, bytes.Clone(result.CertificateDataJSON))
	writeErr := db.Update(tx)
	readErr := db.verifyClassicSQLCertificateBytes(result, encoded)
	if readErr != nil {
		if writeErr != nil {
			return fmt.Errorf("classic SQL CA certificate effect is uncertain: %w; read-back: %v",
				writeErr, readErr)
		}
		return readErr
	}
	return nil
}

// ClassicSQLCARecordDigest identifies the exact durable CA registry value.
// It is meaningful only after VerifyClassicSQLCertificate succeeds.
func ClassicSQLCARecordDigest(result ClassicSQLCACertificate) ([sha256.Size]byte, error) {
	result = cloneClassicSQLCACertificate(result)
	encoded, err := encodeClassicSQLCARecord(result)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// ClassicSQLCAValueRequirements shares the CA certificate bounds with the
// offline initializer without duplicating their source constants.
func ClassicSQLCAValueRequirements() []SQLValueRequirement {
	return []SQLValueRequirement{
		{Table: append([]byte(nil), classicSQLCACertificatesTable...), RequiredBytes: maxClassicSQLCARecordBytes},
		{Table: append([]byte(nil), certsTable...), RequiredBytes: composite.MaxTransportChainDERBytes},
		{Table: append([]byte(nil), certsDataTable...), RequiredBytes: maxClassicSQLCACertificateDataBytes},
	}
}

// EnsureClassicSQLCAStoreCapacity verifies the physical SQL value columns
// before the classic listener can sign. Migration is restricted to an offline
// initialization handle; this method never creates an absent table.
func (db *DB) EnsureClassicSQLCAStoreCapacity(migrate bool) error {
	for _, entry := range ClassicSQLCAValueRequirements() {
		if err := db.EnsureClassicSQLValueCapacity(entry.Table,
			entry.RequiredBytes, migrate); err != nil {
			return fmt.Errorf("classic SQL CA table %s lacks capacity: %w", entry.Table, err)
		}
	}
	return nil
}
