//go:build !nomysql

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

const selectSLHProofMySQLLeaf = `
SELECT CASE WHEN OCTET_LENGTH(nvalue) <= ? THEN nvalue ELSE NULL END
FROM slh_proof_certificate_v1 WHERE nkey = ?`

const selectSLHProofMySQLPaths = `
SELECT nkey,
       CASE WHEN OCTET_LENGTH(nvalue) <= ? THEN nvalue ELSE NULL END
FROM slh_proof_certificate_path_v1
WHERE nkey >= ? AND nkey <= ?
ORDER BY nkey LIMIT ?`

// appendCertificatePath indexes each exact path under a 64-byte key. The
// prefix is the leaf digest; the suffix is the path digest. Different paths
// cannot overwrite a shared directory under multi-instance writes.
func (store *mySQLSLHProofStore) appendCertificatePath(tx *database.Tx,
	leafDER []byte, path SLHProofIssuerChain,
) error {
	if store == nil || store.database == nil || tx == nil ||
		len(leafDER) == 0 || len(leafDER) > maxSLHProofStoredValueBytes {
		return errors.New("SLH proof MySQL certificate write is unavailable")
	}
	thumbprint := sha256.Sum256(leafDER)
	previousLeaf, err := store.database.GetBounded(slhProofCertificateTable,
		thumbprint[:], maxSLHProofStoredValueBytes)
	if err == nil {
		if !bytes.Equal(previousLeaf, leafDER) {
			return errors.New("SLH proof MySQL leaf fingerprint is inconsistent")
		}
	} else if !database.IsErrNotFound(err) {
		return errors.New("SLH proof MySQL leaf index is unavailable")
	}
	pathBytes, err := json.Marshal(path)
	if err != nil || len(pathBytes) > maxSLHProofStoredValueBytes {
		return errors.New("SLH proof MySQL path encoding failed")
	}
	pathDigest := sha256.Sum256(pathBytes)
	key := make([]byte, 0, 2*sha256.Size)
	key = append(key, thumbprint[:]...)
	key = append(key, pathDigest[:]...)
	previousPath, err := store.database.GetBounded(slhProofCertificatePathTable,
		key, maxSLHProofStoredValueBytes)
	if err == nil {
		if !bytes.Equal(previousPath, pathBytes) {
			return errors.New("SLH proof MySQL path digest is inconsistent")
		}
	} else if !database.IsErrNotFound(err) {
		return errors.New("SLH proof MySQL path index is unavailable")
	}
	if previousLeaf == nil {
		tx.Cmp(slhProofCertificateTable, thumbprint[:], nil)
	} else {
		tx.Cmp(slhProofCertificateTable, thumbprint[:], previousLeaf)
	}
	tx.Set(slhProofCertificateTable, thumbprint[:], leafDER)
	if previousPath == nil {
		tx.Cmp(slhProofCertificatePathTable, key, nil)
		tx.Set(slhProofCertificatePathTable, key, pathBytes)
	}
	return nil
}

// getCertificate bounds every SQL value before materialization and the
// aggregate before returning it. The primary-key range covers only paths
// whose first 32 bytes equal the requested leaf fingerprint.
func (store *mySQLSLHProofStore) getCertificate(ctx context.Context,
	thumbprint [sha256.Size]byte, maxRecordBytes int64,
) (*SLHProofCertificateRecord, error) {
	if store == nil || store.connection == nil || ctx == nil ||
		ctx.Err() != nil || maxRecordBytes <= 0 {
		return nil, errors.New("SLH proof MySQL resolution is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, database.DefaultSQLOperationTimeout)
	defer cancel()
	var leafDER []byte
	if err := store.connection.QueryRowContext(ctx,
		selectSLHProofMySQLLeaf, maxSLHProofStoredValueBytes,
		thumbprint[:]).Scan(&leafDER); err != nil {
		return nil, errors.New("SLH proof MySQL leaf is unavailable")
	}
	if len(leafDER) == 0 || len(leafDER) > maxSLHProofStoredValueBytes ||
		int64(len(leafDER)) > maxRecordBytes {
		return nil, errors.New("SLH proof MySQL leaf exceeds the read limit")
	}
	actualLeaf := sha256.Sum256(leafDER)
	if actualLeaf != thumbprint {
		return nil, errors.New("SLH proof MySQL leaf fingerprint differs")
	}
	remaining := maxRecordBytes - int64(len(leafDER))
	if remaining <= 0 {
		return nil, errors.New("SLH proof MySQL path exceeds the read limit")
	}
	first := make([]byte, 2*sha256.Size)
	last := make([]byte, 2*sha256.Size)
	copy(first, thumbprint[:])
	copy(last, thumbprint[:])
	for index := sha256.Size; index < len(last); index++ {
		last[index] = 0xff
	}
	rowLimit := remaining/minSLHProofPathJSONBytes + 1
	rows, err := store.connection.QueryContext(ctx, selectSLHProofMySQLPaths,
		maxSLHProofStoredValueBytes, first, last, rowLimit)
	if err != nil {
		return nil, errors.New("SLH proof MySQL path query is unavailable")
	}
	defer rows.Close()
	record := &SLHProofCertificateRecord{LeafDER: leafDER}
	for rows.Next() {
		var key, pathBytes []byte
		if err := rows.Scan(&key, &pathBytes); err != nil {
			return nil, errors.New("SLH proof MySQL path row is invalid")
		}
		if len(key) != 2*sha256.Size ||
			!bytes.Equal(key[:sha256.Size], thumbprint[:]) ||
			len(pathBytes) == 0 || len(pathBytes) > maxSLHProofStoredValueBytes ||
			int64(len(pathBytes)) > remaining {
			return nil, errors.New("SLH proof MySQL path exceeds the read limit")
		}
		remaining -= int64(len(pathBytes))
		actualPath := sha256.Sum256(pathBytes)
		if !bytes.Equal(actualPath[:], key[sha256.Size:]) {
			return nil, errors.New("SLH proof MySQL path digest differs")
		}
		var path SLHProofIssuerChain
		if err := decodeSLHProofIssuerChain(pathBytes, &path); err != nil {
			return nil, errors.New("SLH proof MySQL path is malformed")
		}
		if path.Origin != SLHProofLocalCertificate &&
			path.Origin != SLHProofExternalCertificate ||
			path.Origin == SLHProofExternalCertificate &&
				path.ProvisionerID == "" {
			return nil, errors.New("SLH proof MySQL path origin is invalid")
		}
		for _, issuer := range path.IssuerDER {
			if len(issuer) == 0 {
				return nil, errors.New("SLH proof MySQL path issuer is invalid")
			}
		}
		record.Chains = append(record.Chains, path)
	}
	if err := rows.Err(); err != nil || len(record.Chains) == 0 {
		return nil, errors.New("SLH proof MySQL paths are unavailable")
	}
	return record, nil
}

var _ slhProofSQLIndex = (*mySQLSLHProofStore)(nil)
