// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
)

// ListSLHProcessingResultsPage examines at most limit compact recovery rows.
// The cursor is opaque to callers and must be passed back unchanged. A nil
// cursor after a non-nil input means the scan reached its end.
func (db *DB) ListSLHProcessingResultsPage(ctx context.Context,
	after []byte, limit int,
) ([]string, []byte, error) {
	if db == nil || ctx == nil || ctx.Err() != nil ||
		limit < 1 || limit > 32 || len(after) > maxAccountOrderIDBytes {
		return nil, nil, errors.New("invalid SLH recovery scan")
	}
	active, err := db.orderV3Active()
	if err != nil || !active {
		return nil, nil, errors.New("SLH recovery requires order v3")
	}
	pager, ok := db.db.(boundedStorePager)
	if !ok {
		return nil, nil, errors.New("bounded SLH recovery scan is unavailable")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, nil, errors.New("bounded SLH recovery state is unavailable")
	}
	page, err := pager.ListPage(slhProcessingResultIndexTable,
		after, limit, maxSLHProcessingIndexBytes)
	if err != nil || len(page) > limit {
		return nil, nil, errors.New("SLH recovery page is unavailable")
	}
	if len(page) == 0 {
		return nil, nil, nil
	}
	ids := make([]string, 0, len(page))
	previous := after
	for _, entry := range page {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if entry == nil || !validAccountOrderID(string(entry.Key)) ||
			bytes.Compare(entry.Key, previous) <= 0 ||
			len(entry.Value) == 0 ||
			len(entry.Value) > maxSLHProcessingIndexBytes {
			return nil, nil, errors.New("SLH recovery page is malformed")
		}
		indexRaw, err := getter.GetBounded(slhProcessingResultIndexTable,
			entry.Key, maxSLHProcessingIndexBytes)
		if nosql.IsErrNotFound(err) {
			// A concurrent publisher removed this result after the page read.
			previous = entry.Key
			continue
		}
		if err != nil || !bytes.Equal(indexRaw, entry.Value) {
			return nil, nil, errors.New("SLH recovery index changed")
		}
		resultRaw, err := getter.GetBounded(slhFinalizationResultTable,
			entry.Key, maxSLHResultRecordBytes)
		if err != nil {
			return nil, nil, errors.New("SLH indexed result is unavailable")
		}
		if _, err := db.readSLHProcessingIndex(string(entry.Key),
			resultRaw); err != nil {
			return nil, nil, err
		}
		stateRaw, err := getter.GetBounded(orderStateV3Table,
			entry.Key, maxOrderV3StateBytes)
		if err != nil {
			return nil, nil, errors.New("SLH recovery order state is unavailable")
		}
		var state orderStateV3
		if canonicalOrderJSON(stateRaw, &state, maxOrderV3StateBytes) != nil {
			return nil, nil, errors.New("SLH recovery order state is malformed")
		}
		switch state.Status {
		case acme.StatusProcessing:
			ids = append(ids, string(entry.Key))
		case acme.StatusValid:
			// A concurrent publisher may remove the index after the reads.
			_, currentErr := getter.GetBounded(slhProcessingResultIndexTable,
				entry.Key, maxSLHProcessingIndexBytes)
			if !nosql.IsErrNotFound(currentErr) {
				return nil, nil, errors.New("terminal SLH result remains indexed")
			}
		default:
			return nil, nil, errors.New("SLH result has incompatible order state")
		}
		previous = entry.Key
	}
	return ids, bytes.Clone(previous), nil
}
