//go:build !windows

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package ratest creates private test directories for the RA witness.
package ratest

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func Directory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	return dir
}
