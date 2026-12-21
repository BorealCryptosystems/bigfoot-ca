//go:build !windows && !linux

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package maintenancecli

import "os"

func ownerOnlyOpenFile(*os.File) bool { return true }
