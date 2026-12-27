// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/smallstep/nosql/database"
)

// readSLHProofIndexedCertificate validates every stored binding and aggregate
// before returning a public record. The nosql driver bounds rows before transfer.
func readSLHProofIndexedCertificate(ctx context.Context, records database.ConditionalRecords,
	thumbprint [sha256.Size]byte, maxRecordBytes int64) (*SLHProofCertificateRecord, error) {
	if records == nil || ctx == nil || maxRecordBytes <= 0 {
		return nil, errors.New("SLH proof resolution is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	leafLimit := int64(maxSLHProofStoredValueBytes)
	if maxRecordBytes < leafLimit {
		leafLimit = maxRecordBytes
	}
	leafDER, err := records.GetBoundedContext(ctx, slhProofCertificateTable, thumbprint[:], int(leafLimit))
	if err != nil {
		return nil, err
	}
	if len(leafDER) == 0 || sha256.Sum256(leafDER) != thumbprint {
		return nil, errors.New("SLH proof leaf fingerprint is inconsistent")
	}
	remaining := maxRecordBytes - int64(len(leafDER))
	if remaining <= 0 {
		return nil, errors.New("SLH proof path exceeds the read limit")
	}
	// Include every key with this prefix, including malformed short/long
	// records, so corruption cannot disappear outside an exact-length range.
	first := thumbprint[:]
	last := bytes.Clone(first)
	for index := len(last) - 1; index >= 0; index-- {
		last[index]++
		if last[index] != 0 {
			break
		}
		if index == 0 {
			last = nil
		}
	}
	valueLimit := int64(maxSLHProofStoredValueBytes)
	if remaining < valueLimit {
		valueLimit = remaining
	}
	options := database.RangeOptions{
		First: first, Last: last, Limit: remaining/minSLHProofPathJSONBytes + 1,
		MaxValueBytes: int(valueLimit),
	}
	record := &SLHProofCertificateRecord{LeafDER: leafDER}
	err = records.ScanRangeContext(ctx, slhProofCertificatePathTable, options, func(entry *database.Entry) error {
		key, pathBytes := entry.Key, entry.Value
		if len(key) != 2*sha256.Size || !bytes.Equal(key[:sha256.Size], thumbprint[:]) ||
			len(pathBytes) == 0 || int64(len(pathBytes)) > remaining {
			return errors.New("SLH proof path exceeds the read limit")
		}
		remaining -= int64(len(pathBytes))
		actualPath := sha256.Sum256(pathBytes)
		if !bytes.Equal(actualPath[:], key[sha256.Size:]) {
			return errors.New("SLH proof path digest is inconsistent")
		}
		var path SLHProofIssuerChain
		if err := decodeSLHProofIssuerChain(pathBytes, &path); err != nil {
			return errors.New("SLH proof path is malformed")
		}
		if path.Origin != SLHProofLocalCertificate && path.Origin != SLHProofExternalCertificate ||
			path.Origin == SLHProofExternalCertificate && path.ProvisionerID == "" {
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
