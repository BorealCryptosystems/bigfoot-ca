// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package ca

import "os"

func operatorOwns(os.FileInfo) bool { return false }
