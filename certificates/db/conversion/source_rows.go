// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func sourceReadRows(path string, engine registry.Engine, limits SourceLimits) (sourceRows, error) {
	rows, err := nosql.ReadPrivateSnapshot(context.Background(), string(engine), path, database.SnapshotLimits{
		MaxRows:  limits.MaxRows,
		MaxBytes: limits.MaxBytes,
	})
	if err != nil {
		return nil, errSource
	}
	return rows, nil
}
