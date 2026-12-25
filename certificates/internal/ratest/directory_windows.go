// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package ratest creates private test directories for the RA witness.
package ratest

import (
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// Unix mode bits do not control Windows inheritance. Set the owner and
// protected DACL atomically, before any test witness or primary is created.
func Directory(t *testing.T) string {
	t.Helper()
	return createDirectory(t, false)
}

func createDirectory(t *testing.T, shared bool) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	sid := user.User.Sid.String()
	descriptor := "O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")"
	if shared {
		// This negative fixture remains empty. No witness is written here.
		descriptor += "(A;OICI;GR;;;BU)"
	}
	sd, err := windows.SecurityDescriptorFromString(descriptor)
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "witness-owner")
	p, err := windows.UTF16PtrFromString(dir)
	require.NoError(t, err)
	attr := windows.SecurityAttributes{SecurityDescriptor: sd}
	attr.Length = uint32(unsafe.Sizeof(attr))
	require.NoError(t, windows.CreateDirectory(p, &attr))
	return dir
}

// EmptySharedDirectory deliberately permits an additional reader for refusal tests.
func EmptySharedDirectory(t *testing.T) string { t.Helper(); return createDirectory(t, true) }
