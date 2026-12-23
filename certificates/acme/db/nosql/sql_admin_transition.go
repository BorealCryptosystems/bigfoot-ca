// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"
	"math"
)

// IdleClassicSQLBarrier returns the exact bytes to compare in the role
// replacement transaction. It never creates or resets an absent generation.
func IdleClassicSQLBarrier(ctx context.Context, reader interface {
	GetBounded(context.Context, []byte, []byte, int) ([]byte, error)
}) ([]byte, error) {
	data, err := reader.GetBounded(ctx, classicFinalizationBarrierTable, classicFinalizationBarrierKey, classicBarrierRecordLimit)
	var state classicSQLBarrier
	if err != nil || canonicalClassicSQLRecord(data, &state) != nil ||
		state.Version != 1 || state.Generation == 0 || state.Generation == math.MaxUint64 ||
		state.Mode != "normal" || state.OwnerCount != 0 || state.MaintenanceHash != [32]byte{} {
		return nil, errors.New("classic SQL finalizer barrier is unavailable, active or invalid")
	}
	return data, nil
}
