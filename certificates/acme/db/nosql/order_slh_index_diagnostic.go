// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

// CheckSLHProcessingIndexPage checks at most limit retained signed results
// against the compact index. It is an operator diagnostic run by the bounded
// maintenance worker, never by a network request. A missing/corrupt entry
// stops this diagnostic until an offline repair; it cannot be skipped safely.
// A pass reads at most 32 result values of at most 1 MiB each, plus 32 state
// and index values under their smaller per-record bounds.
func (db *DB) CheckSLHProcessingIndexPage(ctx context.Context,
	after []byte, limit int,
) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if db == nil || ctx == nil ||
		limit < 1 || limit > 32 || len(after) > maxAccountOrderIDBytes {
		return nil, errors.New("invalid SLH recovery index diagnostic")
	}
	active, err := db.orderV3ActiveContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("ACME maintenance schema is unavailable: %w", err)
	}
	if !active {
		return nil, errors.New("SLH recovery index diagnostic requires v3")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded SLH diagnostic reads are unavailable")
	}
	page, err := db.boundedPage(ctx, slhFinalizationResultTable,
		after, maxSLHResultRecordBytes)
	if err != nil {
		return nil, err
	}
	if len(page) == 0 {
		return nil, nil
	}
	if len(page) > limit {
		page = page[:limit]
	}
	previous := after
	for _, entry := range page {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry == nil || !validAccountOrderID(string(entry.Key)) ||
			bytes.Compare(entry.Key, previous) <= 0 {
			return nil, errors.New("SLH diagnostic result identity is invalid")
		}
		_, raw, err := db.readSLHSignedResult(string(entry.Key))
		if err != nil || !bytes.Equal(raw, entry.Value) {
			return nil, errors.New("SLH diagnostic signed result differs")
		}
		stateRaw, err := getter.GetBounded(orderStateV3Table,
			entry.Key, maxOrderV3StateBytes)
		if err != nil {
			return nil, errors.New("SLH diagnostic order state is unavailable")
		}
		var state orderStateV3
		if canonicalOrderJSON(stateRaw, &state, maxOrderV3StateBytes) != nil {
			return nil, errors.New("SLH diagnostic order state is malformed")
		}
		switch state.Status {
		case acme.StatusProcessing:
			if _, err := db.readSLHProcessingIndex(
				string(entry.Key), raw); err != nil {
				return nil, err
			}
		case acme.StatusValid:
			_, err := getter.GetBounded(slhProcessingResultIndexTable,
				entry.Key, maxSLHProcessingIndexBytes)
			if !nosql.IsErrNotFound(err) {
				return nil, errors.New("terminal SLH result remains indexed")
			}
		default:
			return nil, errors.New("SLH diagnostic order state is incompatible")
		}
		previous = entry.Key
	}
	return bytes.Clone(previous), nil
}
