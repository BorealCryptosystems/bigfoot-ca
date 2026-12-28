// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func sourceOutside(src, work string) bool {
	relative, err := filepath.Rel(src, work)
	return err == nil && (relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}

// SourceSeal fingerprints all of a closed store's physical files in name
// order. The operator freezes the original before taking the copy, verifies
// this seal independently, and retains both until the migration is accepted.
// For a witness use registry.Bolt. No file is opened for writing.
func SourceSeal(path string, engine registry.Engine, limits SourceLimits) (registry.Digest, error) {
	return copySealed(path, engine, limits, "")
}

func copySealed(path string, engine registry.Engine, limits SourceLimits, target string) (registry.Digest, error) {
	if !limits.valid() {
		return registry.Digest{}, errSource
	}
	digest := sha256.New()
	sourceField(digest, []byte("bigfoot-frozen-source/v1"))
	sourceField(digest, []byte(engine))
	err := nosql.CopyClosedFiles(context.Background(), string(engine), path, target, database.ClosedFileLimits{
		MaxFiles:       limits.MaxFiles,
		MaxBytes:       int64(limits.MaxBytes),
		SingleFileName: "authority.db",
	}, digest)
	if err != nil {
		return registry.Digest{}, errSource
	}
	return registry.Digest(digest.Sum(nil)), nil
}
