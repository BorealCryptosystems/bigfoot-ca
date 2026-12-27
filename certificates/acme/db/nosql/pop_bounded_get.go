// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"errors"

	"github.com/smallstep/nosql/database"
)

type boundedPointGetter interface {
	GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error)
}

func (db *DB) getPoPBounded(bucket, key []byte, maxValueBytes int) ([]byte, error) {
	if err := database.ValidateBoundedGet(key, maxValueBytes); err != nil {
		return nil, err
	}
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return nil, errors.New("ACME PoP store requires bounded point reads")
	}
	return getter.GetBounded(bucket, key, maxValueBytes)
}

// getBoundedContext is shared by context-bearing ACME reads. The existing
// context-free helpers retain their separate observation/startup contracts.
func (db *DB) getBoundedContext(ctx context.Context, bucket, key []byte, maxValueBytes int) ([]byte, error) {
	if err := database.ValidateContextBoundedGet(ctx, key, maxValueBytes); err != nil {
		return nil, err
	}
	if db == nil || db.db == nil {
		return nil, errors.New("ACME store is unavailable")
	}
	reader, ok := db.db.(database.ContextBoundedReader)
	if !ok {
		return nil, database.ErrOpNotSupported
	}
	return reader.GetBoundedContext(ctx, bucket, key, maxValueBytes)
}
