//go:build nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"fmt"
	"strings"

	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/memory"
)

func optionalDriver(driver string) (database.DB, error) {
	if strings.EqualFold(driver, "memory") {
		return &memory.DB{}, nil
	}
	return nil, fmt.Errorf("%w: database driver unavailable", database.ErrOpNotSupported)
}

func optionalHandle(store database.DB) bool {
	_, ok := store.(*memory.DB)
	return ok
}
