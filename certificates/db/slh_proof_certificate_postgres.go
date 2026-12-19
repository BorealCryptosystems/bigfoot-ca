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

const createSLHProofPostgreSQLPathIndex = `
CREATE INDEX IF NOT EXISTS slh_proof_certificate_path_thumb_v1_idx
ON slh_proof_certificate_path_v1 ((substring(nkey from 1 for 32)))`

const selectSLHProofPostgreSQLPaths = `
SELECT nkey,
       CASE WHEN octet_length(nvalue) <= $2 THEN nvalue ELSE NULL END
FROM slh_proof_certificate_path_v1
WHERE substring(nkey from 1 for 32) = $1
ORDER BY nkey
LIMIT $3`

const selectSLHProofPostgreSQLLeaf = `
SELECT CASE WHEN octet_length(nvalue) <= $2 THEN nvalue ELSE NULL END
FROM slh_proof_certificate_v1 WHERE nkey = $1`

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
	if db.sqlSchemaValidationOnly {
		ctx, cancel := context.WithTimeout(context.Background(),
			database.DefaultSQLOperationTimeout)
		defer cancel()
		var exists bool
		err := store.connection.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_indexes WHERE schemaname = current_schema()
			AND tablename = 'slh_proof_certificate_path_v1'
			AND indexname = 'slh_proof_certificate_path_thumb_v1_idx')`).Scan(&exists)
		if err != nil || !exists {
			_ = store.Close()
			return nil, errors.New("SLH proof PostgreSQL certificate path index is unavailable")
		}
	} else if _, err := store.connection.Exec(createSLHProofPostgreSQLPathIndex); err != nil {
		_ = store.Close()
		return nil, errors.New("SLH proof PostgreSQL certificate path index is unavailable")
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

// getCertificate reads all path variants up to the configured aggregate
// byte limit. PostgreSQL does not transmit a value larger than that limit.
// Every path digest and the exact leaf fingerprint are checked on read.
func (store *postgreSQLSLHProofReplayStore) getCertificate(
	ctx context.Context, thumbprint [sha256.Size]byte, maxRecordBytes int64,
) (*SLHProofCertificateRecord, error) {
	if store == nil || store.database == nil || store.connection == nil ||
		ctx == nil || maxRecordBytes <= 0 {
		return nil, errors.New("SLH proof PostgreSQL resolution is unavailable")
	}
	var leafDER []byte
	if err := store.connection.QueryRowContext(ctx,
		selectSLHProofPostgreSQLLeaf, thumbprint[:], maxRecordBytes).
		Scan(&leafDER); err != nil {
		return nil, err
	}
	if len(leafDER) == 0 || int64(len(leafDER)) > maxRecordBytes {
		return nil, errors.New("SLH proof PostgreSQL leaf exceeds the read limit")
	}
	actualLeaf := sha256.Sum256(leafDER)
	if !bytes.Equal(actualLeaf[:], thumbprint[:]) {
		return nil, errors.New("SLH proof PostgreSQL leaf fingerprint is inconsistent")
	}
	remaining := maxRecordBytes - int64(len(leafDER))
	rowLimit := remaining/minSLHProofPathJSONBytes + 1
	rows, err := store.connection.QueryContext(ctx, selectSLHProofPostgreSQLPaths,
		thumbprint[:], remaining, rowLimit)
	if err != nil {
		return nil, errors.New("SLH proof PostgreSQL path query is unavailable")
	}
	defer rows.Close()
	record := &SLHProofCertificateRecord{LeafDER: leafDER}
	for rows.Next() {
		var key, pathBytes []byte
		if err := rows.Scan(&key, &pathBytes); err != nil {
			return nil, errors.New("SLH proof PostgreSQL path row is invalid")
		}
		if len(key) != 2*sha256.Size ||
			!bytes.Equal(key[:sha256.Size], thumbprint[:]) ||
			len(pathBytes) == 0 || int64(len(pathBytes)) > remaining {
			return nil, errors.New("SLH proof PostgreSQL path exceeds the read limit")
		}
		remaining -= int64(len(pathBytes))
		actualPath := sha256.Sum256(pathBytes)
		if !bytes.Equal(actualPath[:], key[sha256.Size:]) {
			return nil, errors.New("SLH proof PostgreSQL path digest is inconsistent")
		}
		var path SLHProofIssuerChain
		if err := decodeSLHProofIssuerChain(pathBytes, &path); err != nil {
			return nil, errors.New("SLH proof PostgreSQL path is malformed")
		}
		if path.Origin != SLHProofLocalCertificate &&
			path.Origin != SLHProofExternalCertificate ||
			path.Origin == SLHProofExternalCertificate && path.ProvisionerID == "" {
			return nil, errors.New("SLH proof PostgreSQL path origin is invalid")
		}
		for _, issuer := range path.IssuerDER {
			if len(issuer) == 0 {
				return nil, errors.New("SLH proof PostgreSQL path issuer is invalid")
			}
		}
		record.Chains = append(record.Chains, path)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("SLH proof PostgreSQL path query failed")
	}
	if len(record.Chains) == 0 {
		return nil, errors.New("SLH proof PostgreSQL certificate has no path")
	}
	return record, nil
}

var _ slhProofSQLIndex = (*postgreSQLSLHProofReplayStore)(nil)
