// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/smallstep/nosql/database"
)

const mtcLifecycleReplayPageSize = 32
const maxMTCLifecycleReplayRecordBytes = 4096

// countMTCLifecycleReplay reads a bounded page at a time. Expired rows can be
// deleted independently of order reservation because an expired proof is
// already rejected before this scan. A failed or uncertain cleanup refuses
// the request; a later scan can safely repeat the deletion.
func (db *DB) countMTCLifecycleReplay(ctx context.Context, now time.Time,
	cleanup bool,
) (int, error) {
	pager, ok := db.db.(boundedStorePager)
	if !ok {
		return 0, errors.New("MTC lifecycle store requires bounded paging")
	}
	var after []byte
	active := 0
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		entries, err := pager.ListPage(mtcLifecycleReplayTable, after,
			mtcLifecycleReplayPageSize, maxMTCLifecycleReplayRecordBytes)
		if err != nil {
			return 0, err
		}
		if len(entries) == 0 {
			return active, nil
		}
		if len(entries) > mtcLifecycleReplayPageSize {
			return 0, errors.New("MTC lifecycle replay page exceeds limit")
		}
		tx := new(database.Tx)
		for _, entry := range entries {
			if entry == nil || len(entry.Key) != sha256.Size ||
				len(entry.Value) == 0 ||
				len(entry.Value) > maxMTCLifecycleReplayRecordBytes ||
				len(after) != 0 && bytes.Compare(entry.Key, after) <= 0 {
				return 0, errors.New("MTC lifecycle replay page is invalid")
			}
			var previous mtcLifecycleReplay
			if json.Unmarshal(entry.Value, &previous) != nil ||
				previous.OrderID == "" || previous.ExpiresAt.IsZero() {
				return 0, errors.New("MTC lifecycle replay state is corrupt")
			}
			if now.Before(previous.ExpiresAt) {
				active++
			} else if cleanup {
				tx.Del(mtcLifecycleReplayTable, entry.Key)
			}
			after = append(after[:0], entry.Key...)
		}
		if len(tx.Operations) != 0 {
			if err := db.db.Update(tx); err != nil {
				return 0, err
			}
		}
	}
}

func (db *DB) getMTCLifecycleReplay(key []byte) ([]byte, error) {
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("MTC lifecycle store requires bounded point reads")
	}
	return getter.GetBounded(mtcLifecycleReplayTable, key,
		maxMTCLifecycleReplayRecordBytes)
}
