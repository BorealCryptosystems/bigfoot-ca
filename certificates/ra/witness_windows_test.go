// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/ratest"
	"github.com/stretchr/testify/require"
)

func TestWindowsWitnessBoundary(t *testing.T) {
	shared := ratest.EmptySharedDirectory(t)
	path := filepath.Join(shared, "witness.db")
	_, err := maintenancecli.PrivateOutputParent(path)
	require.Error(t, err)
	_, err = openWitness(path, true, true)
	require.Error(t, err)
	entries, err := os.ReadDir(shared)
	require.NoError(t, err)
	require.Empty(t, entries)
	valid := ratest.Directory(t)
	path = filepath.Join(valid, "witness.db")
	parent, err := maintenancecli.PrivateOutputParent(path)
	require.NoError(t, err)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	require.NoError(t, err)
	private := maintenancecli.PrivateOpenFile(f)
	require.NoError(t, f.Close())
	require.True(t, private)
	require.True(t, maintenancecli.SamePrivateOutputParent(path, parent))
	w, err := openWitness(path, true, true)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.False(t, maintenancecli.SamePrivateOutputParent(filepath.Join(ratest.Directory(t), "witness.db"), parent))
}
