// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package fileutil

import (
	"errors"
	"os"
)

func OpenRegularReadOnly(string) (*os.File, error) { return nil, errors.ErrUnsupported }
