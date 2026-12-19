// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"errors"

	"github.com/smallstep/nosql/database"
)

type boundedStorePager interface {
	ListPage(bucket, after []byte, limit, maxValueBytes int) ([]*database.Entry, error)
}

const boundedReadPageSize = 32
const boundedReadPageBytes = 32 << 20

func (db *DB) boundedPage(table, after []byte, maxValue int) ([]*database.Entry, error) {
	if db == nil || db.db == nil || maxValue <= 0 ||
		maxValue > boundedReadPageBytes {
		return nil, errors.New("invalid bounded ACME page value limit")
	}
	pageSize := boundedReadPageSize
	if pageSize > boundedReadPageBytes/maxValue {
		pageSize = boundedReadPageBytes / maxValue
	}
	pager, ok := db.db.(boundedStorePager)
	if !ok {
		return nil, errors.New("bounded ACME paging is unavailable")
	}
	page, err := pager.ListPage(table, after, pageSize, maxValue)
	if err != nil || len(page) > pageSize {
		return nil, errors.New("bounded ACME page is unavailable or oversized")
	}
	previous := after
	for _, entry := range page {
		if entry == nil || len(entry.Key) == 0 || len(entry.Key) > 255 ||
			bytes.Compare(entry.Key, previous) <= 0 || len(entry.Value) > maxValue {
			return nil, errors.New("bounded ACME page is malformed")
		}
		previous = entry.Key
	}
	return page, nil
}

func (db *DB) boundedValue(table, key []byte, maxValue int) ([]byte, error) {
	if db == nil || db.db == nil {
		return nil, errors.New("bounded ACME store is unavailable")
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("bounded ACME reads are unavailable")
	}
	return getter.GetBounded(table, key, maxValue)
}
