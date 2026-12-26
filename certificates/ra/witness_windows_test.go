// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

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

func TestWindowsWitnessFileIdentity(t *testing.T) {
	dir := ratest.Directory(t)
	path := filepath.Join(dir, "shared.db")
	parent, err := maintenancecli.PrivateOutputParent(path)
	require.NoError(t, err)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")(A;;GR;;;BU)")
	require.NoError(t, err)
	name, err := windows.UTF16PtrFromString(path)
	require.NoError(t, err)
	attr := windows.SecurityAttributes{SecurityDescriptor: sd}
	attr.Length = uint32(unsafe.Sizeof(attr))
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ, &attr, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	require.NoError(t, err)
	require.NoError(t, windows.CloseHandle(handle))
	require.True(t, maintenancecli.SamePrivateOutputParent(path, parent))
	_, err = openWitness(path, true, true)
	require.ErrorIs(t, err, errUnavailable)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Zero(t, info.Size())

	path = filepath.Join(dir, "private.db")
	create := func() {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		w, err := openWitness(path, true, true)
		require.NoError(t, err)
		require.NoError(t, w.Close())
	}
	create()
	original, err := witnessIdentity(path, false)
	require.NoError(t, err)
	require.NoError(t, os.Rename(path, path+".original"))
	create()
	_, err = openCheckedWitness(path, true, original, parent)
	require.ErrorIs(t, err, errUnavailable)
	w, err := openWitness(path, false, false)
	require.NoError(t, err)
	require.NoError(t, w.Close())
}
