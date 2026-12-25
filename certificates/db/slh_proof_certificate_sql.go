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
func (store *sqlProofStore) appendCertificatePath(tx *database.Tx,
	leafDER []byte, path SLHProofIssuerChain,
) error {
	if !store.available() || store.database == nil || tx == nil ||
		len(leafDER) == 0 || len(leafDER) > maxSLHProofStoredValueBytes {
		return errors.New("SLH proof certificate write is unavailable")
	}
	thumbprint := sha256.Sum256(leafDER)
	previousLeaf, err := store.database.GetBounded(slhProofCertificateTable,
		thumbprint[:], maxSLHProofStoredValueBytes)
	if err == nil {
		if !bytes.Equal(previousLeaf, leafDER) {
			return errors.New("SLH proof leaf fingerprint is inconsistent")
		}
	} else if !database.IsErrNotFound(err) {
		return errors.New("SLH proof leaf index is unavailable")
	}
	pathBytes, err := json.Marshal(path)
	if err != nil || len(pathBytes) > maxSLHProofStoredValueBytes {
		return errors.New("SLH proof path encoding failed")
	}
	pathDigest := sha256.Sum256(pathBytes)
	key := make([]byte, 0, 2*sha256.Size)
	key = append(key, thumbprint[:]...)
	key = append(key, pathDigest[:]...)
	previousPath, err := store.database.GetBounded(slhProofCertificatePathTable,
		key, maxSLHProofStoredValueBytes)
	if err == nil {
		if !bytes.Equal(previousPath, pathBytes) {
			return errors.New("SLH proof path digest is inconsistent")
		}
	} else if !database.IsErrNotFound(err) {
		return errors.New("SLH proof path index is unavailable")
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
// aggregate before returning it. The driver selects only paths
// whose first 32 bytes equal the requested leaf fingerprint.
func (store *sqlProofStore) getCertificate(ctx context.Context,
	thumbprint [sha256.Size]byte, maxRecordBytes int64,
) (*SLHProofCertificateRecord, error) {
	if !store.available() || ctx == nil ||
		ctx.Err() != nil || maxRecordBytes <= 0 {
		return nil, errors.New("SLH proof resolution is unavailable")
	}

	leafDER, err := store.records.ReadProofLeaf(ctx, thumbprint, min(maxRecordBytes, maxSLHProofStoredValueBytes))
	if err != nil {
		if store.format == mysqlProofFormat {
			return nil, errors.New("SLH proof MySQL leaf is unavailable")
		}
		return nil, err
	}
	if sha256.Sum256(leafDER) != thumbprint {
		return nil, errors.New("SLH proof leaf fingerprint differs")
	}
	remaining := maxRecordBytes - int64(len(leafDER))
	if remaining <= 0 {
		return nil, errors.New("SLH proof path exceeds the read limit")
	}
	rowLimit := remaining/minSLHProofPathJSONBytes + 1
	record := &SLHProofCertificateRecord{LeafDER: leafDER}
	err = store.records.VisitProofPaths(ctx, thumbprint, min(remaining, maxSLHProofStoredValueBytes), rowLimit, func(key, pathBytes []byte) error {
		if len(key) != 2*sha256.Size ||
			!bytes.Equal(key[:sha256.Size], thumbprint[:]) ||
			len(pathBytes) == 0 || len(pathBytes) > maxSLHProofStoredValueBytes ||
			int64(len(pathBytes)) > remaining {
			return errors.New("SLH proof path exceeds the read limit")
		}
		remaining -= int64(len(pathBytes))
		actualPath := sha256.Sum256(pathBytes)
		if !bytes.Equal(actualPath[:], key[sha256.Size:]) {
			return errors.New("SLH proof path digest differs")
		}
		var path SLHProofIssuerChain
		if err := decodeSLHProofIssuerChain(pathBytes, &path); err != nil {
			return errors.New("SLH proof path is malformed")
		}
		if path.Origin != SLHProofLocalCertificate &&
			path.Origin != SLHProofExternalCertificate ||
			path.Origin == SLHProofExternalCertificate &&
				path.ProvisionerID == "" {
			return errors.New("SLH proof path origin is invalid")
		}
		for _, issuer := range path.IssuerDER {
			if len(issuer) == 0 {
				return errors.New("SLH proof path issuer is invalid")
			}
		}
		record.Chains = append(record.Chains, path)

		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(record.Chains) == 0 {
		return nil, errors.New("SLH proof certificate has no path")
	}
	return record, nil
}

var _ slhProofSQLIndex = (*sqlProofStore)(nil)
