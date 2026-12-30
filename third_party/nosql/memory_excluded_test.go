//go:build !nosqlmemory

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql_test

import (
	"github.com/smallstep/nosql"
	"testing"
)

func TestMemoryExcludedFromProduction(t *testing.T) {
	for _, name := range []string{"memory", "MEMORY"} {
		if _, err := nosql.New(name, ""); err == nil {
			t.Fatal("ephemeral driver in production")
		}
		if _, err := nosql.DriverScope(name); err == nil {
			t.Fatal("ephemeral scope in production")
		}
	}
}
