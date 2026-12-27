//go:build !nopgx

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql/database"
)

// EnablePostgreSQLSLHProofCertificateIndex enables the shared certificate
// index and atomic replay store on the configured PostgreSQL database. It
// retains no JWS or private key in the certificate index.
func (db *DB) EnablePostgreSQLSLHProofCertificateIndex(dataSource,
	databaseName string,
) (SLHProofReplayStore, error) {
	if db == nil || db.DB == nil {
		return nil, errors.New("SLH proof PostgreSQL database is unavailable")
	}
	db.slhProofCertificateMu.Lock()
	defer db.slhProofCertificateMu.Unlock()
	if db.slhProofCertificateIndex.Load() ||
		db.activeSLHProofSQLIndex() != nil {
		return nil, errors.New("SLH proof certificate index is already enabled")
	}
	store, err := NewPostgreSQLSLHProofReplayStore(db,
		"postgresql", dataSource, databaseName)
	if err != nil {
		return nil, err
	}
	for _, table := range [][]byte{
		slhProofCertificateTable,
		slhProofCertificatePathTable,
	} {
		if err := db.CreateTable(table); err != nil {
			_ = store.Close()
			return nil, errors.New("SLH proof PostgreSQL certificate table is unavailable")
		}
	}
	db.slhProofPostgreSQL = store
	db.slhProofCertificateIndex.Store(true)
	return store, nil
}

// appendCertificatePath stages an immutable public path under the leaf
// fingerprint and path digest. The caller commits this in the same nosql
// transaction as the issued certificate and its provisioner metadata.
func (store *postgreSQLSLHProofReplayStore) appendCertificatePath(
	tx *database.Tx, leafDER []byte, path SLHProofIssuerChain,
) error {
	if store == nil || store.database == nil || tx == nil || len(leafDER) == 0 {
		return errors.New("SLH proof PostgreSQL certificate write is unavailable")
	}
	thumbprint := sha256.Sum256(leafDER)
	previousLeaf, err := store.database.GetBounded(slhProofCertificateTable,
		thumbprint[:], maxSLHProofStoredValueBytes)
	if err == nil {
		if !bytes.Equal(previousLeaf, leafDER) {
			return errors.New("SLH proof PostgreSQL certificate fingerprint is inconsistent")
		}
	} else if !database.IsErrNotFound(err) {
		return errors.New("SLH proof PostgreSQL certificate index is unavailable")
	}
	pathBytes, err := json.Marshal(path)
	if err != nil || len(pathBytes) > maxSLHProofStoredValueBytes {
		return errors.New("SLH proof PostgreSQL path encoding failed")
	}
	pathDigest := sha256.Sum256(pathBytes)
	key := make([]byte, 0, 2*sha256.Size)
	key = append(key, thumbprint[:]...)
	key = append(key, pathDigest[:]...)
	previousPath, err := store.database.GetBounded(slhProofCertificatePathTable,
		key, maxSLHProofStoredValueBytes)
	if err == nil {
		if !bytes.Equal(previousPath, pathBytes) {
			return errors.New("SLH proof PostgreSQL path digest is inconsistent")
		}
	} else if !database.IsErrNotFound(err) {
		return errors.New("SLH proof PostgreSQL path index is unavailable")
	}
	if previousLeaf == nil {
		tx.Cmp(slhProofCertificateTable, thumbprint[:], nil)
	} else {
		tx.Cmp(slhProofCertificateTable, thumbprint[:], previousLeaf)
	}
	tx.Set(slhProofCertificateTable, thumbprint[:], leafDER)
	if database.IsErrNotFound(err) {
		tx.Cmp(slhProofCertificatePathTable, key, nil)
		tx.Set(slhProofCertificatePathTable, key, pathBytes)
	}
	return nil
}

// getCertificate resolves the indexed paths through the configured nosql store.
func (store *postgreSQLSLHProofReplayStore) getCertificate(ctx context.Context,
	thumbprint [sha256.Size]byte, maxRecordBytes int64) (*SLHProofCertificateRecord, error) {
	if store == nil || store.closed.Load() {
		return nil, errors.New("SLH proof store is unavailable")
	}
	return readSLHProofIndexedCertificate(ctx, store.records, thumbprint, maxRecordBytes)
}

var _ slhProofSQLIndex = (*postgreSQLSLHProofReplayStore)(nil)
