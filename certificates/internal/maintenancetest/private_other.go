//go:build !windows

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package maintenancetest

import "testing"

func PrivateFile(*testing.T, string) {}
func PublicFile(*testing.T, string)  {}
