//go:build !wasm && !windows && !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package fileutil

import "os"

func openRegularNonblocking(path string) (*os.File, error) {
	return os.Open(path)
}
