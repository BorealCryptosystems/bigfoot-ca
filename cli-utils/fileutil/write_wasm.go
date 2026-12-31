// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package fileutil

import (
	"errors"
	"os"
)

func WriteFile(string, []byte, os.FileMode) error    { return errors.ErrUnsupported }
func PrependLine(string, []byte, os.FileMode) error  { return errors.ErrUnsupported }
func WriteSnippet(string, []byte, os.FileMode) error { return errors.ErrUnsupported }
