// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package step

import (
	"errors"
	"fmt"
	"os"
)

func reportInvalidAttribute(format string, attr string) { fmt.Fprintf(os.Stderr, format, attr) }
func (*CtxState) PromptContext() error                  { return errors.ErrUnsupported }
