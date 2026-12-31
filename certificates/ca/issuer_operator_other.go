// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package ca

import "os"

func operatorOwns(os.FileInfo) bool               { return false }
func lockIssuerEndpoint(string) (*os.File, error) { return nil, ErrIssuerServiceFile }
