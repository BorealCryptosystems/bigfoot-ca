//go:build !nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"fmt"

	"github.com/smallstep/nosql/database"
)

func optionalDriver(driver string) (database.DB, error) {
	return nil, fmt.Errorf("%w: database driver unavailable", database.ErrOpNotSupported)
}

func optionalHandle(database.DB) bool { return false }
