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

// getCertificate resolves indexed paths through the authority's nosql handle.
func (store *mySQLSLHProofStore) getCertificate(ctx context.Context,
	thumbprint [sha256.Size]byte, maxRecordBytes int64) (*SLHProofCertificateRecord, error) {
	if store == nil || store.closed.Load() {
		return nil, errors.New("SLH proof store is unavailable")
	}
	return readSLHProofIndexedCertificate(ctx, store.records, thumbprint, maxRecordBytes)
}

var _ slhProofSQLIndex = (*mySQLSLHProofStore)(nil)
