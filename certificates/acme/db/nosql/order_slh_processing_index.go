// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql"
)

const maxSLHProcessingIndexBytes = 512

type slhProcessingIndexRecord struct {
	Version    int      `json:"version"`
	OrderID    string   `json:"orderId"`
	ResultHash [32]byte `json:"resultHash"`
}

func encodeSLHProcessingIndex(orderID string,
	resultRaw []byte,
) ([]byte, error) {
	if !validAccountOrderID(orderID) ||
		len(resultRaw) == 0 || len(resultRaw) > maxSLHResultRecordBytes {
		return nil, errors.New("invalid SLH processing result index")
	}
	encoded, err := json.Marshal(slhProcessingIndexRecord{
		Version: 1, OrderID: orderID,
		ResultHash: sha256.Sum256(resultRaw),
	})
	if err != nil || len(encoded) > maxSLHProcessingIndexBytes {
		return nil, errors.New("SLH processing result index exceeds limit")
	}
	return encoded, nil
}

func (db *DB) readSLHProcessingIndex(orderID string,
	resultRaw []byte,
) ([]byte, error) {
	if db == nil || db.db == nil {
		return nil, errors.New("SLH processing index is unavailable")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok || !validAccountOrderID(orderID) {
		return nil, errors.New("bounded SLH processing index is unavailable")
	}
	encoded, err := getter.GetBounded(slhProcessingResultIndexTable,
		[]byte(orderID), maxSLHProcessingIndexBytes)
	if nosql.IsErrNotFound(err) {
		return nil, errors.New("SLH processing result index is missing")
	}
	if err != nil {
		return nil, errors.New("SLH processing result index is unavailable")
	}
	expected, err := encodeSLHProcessingIndex(orderID, resultRaw)
	if err != nil || !bytes.Equal(encoded, expected) {
		return nil, errors.New("SLH processing result index differs")
	}
	var record slhProcessingIndexRecord
	if canonicalClassicSQLRecord(encoded, &record) != nil ||
		record.Version != 1 || record.OrderID != orderID ||
		record.ResultHash != sha256.Sum256(resultRaw) {
		return nil, errors.New("SLH processing result index is malformed")
	}
	return encoded, nil
}
