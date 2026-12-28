// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"testing"

	"github.com/smallstep/nosql/testutil"
)

func sqlCASBackends(t testing.TB) []struct {
	name string
	dsn  string
} {
	t.Helper()
	configured := testutil.SQLBackends(t)
	backends := make([]struct {
		name string
		dsn  string
	}, 0, len(configured))
	for _, backend := range configured {
		backends = append(backends, struct {
			name string
			dsn  string
		}{
			name: backend.Name,
			dsn:  backend.DSN,
		})
	}
	return backends
}
