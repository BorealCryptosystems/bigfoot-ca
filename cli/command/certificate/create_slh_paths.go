// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// slhPathsAlias also compares the resolved parents of outputs that do not
// exist yet. An unresolved path is refused before either output is written.
func slhPathsAlias(first, second string) bool {
	if compositeCSRPathAliasesKey(first, second) {
		return true
	}
	firstCanonical, firstErr := slhCanonicalOutputPath(first)
	secondCanonical, secondErr := slhCanonicalOutputPath(second)
	if firstErr != nil || secondErr != nil {
		return true
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(firstCanonical, secondCanonical)
	}
	return firstCanonical == secondCanonical
}

func slhCanonicalOutputPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(absolute)), nil
}
