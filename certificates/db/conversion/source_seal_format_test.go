// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestSourceSealFormat(t *testing.T) {
	ca, der, rev, list := legacyPublicMaterial(t)
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			source := sealedSource(t, engine, ca, der, rev, list)
			var names []string
			if engine == registry.Bolt {
				names = []string{"authority.db"}
			} else {
				entries, err := os.ReadDir(source.Path)
				sourceMust(t, err)
				for _, entry := range entries {
					names = append(names, entry.Name())
				}
				sort.Strings(names)
			}
			// This is the stable external seal format, independent of the nosql reader.
			var frame []byte
			for _, field := range []string{"bigfoot-frozen-source/v1", string(engine)} {
				frame = binary.BigEndian.AppendUint64(frame, uint64(len(field)))
				frame = append(frame, field...)
			}
			for _, name := range names {
				path := source.Path
				if engine != registry.Bolt {
					path = filepath.Join(path, name)
				}
				content, err := os.ReadFile(path)
				sourceMust(t, err)
				frame = binary.BigEndian.AppendUint64(frame, uint64(len(name)))
				frame = append(frame, name...)
				frame = binary.BigEndian.AppendUint64(frame, uint64(len(content)))
				frame = append(frame, content...)
			}
			expected := registry.Digest(sha256.Sum256(frame))
			actual, err := SourceSeal(source.Path, engine, source.Limits)
			sourceMust(t, err)
			if actual != expected || actual != source.Seal {
				t.Fatal("frozen-source/v1 format changed")
			}
		})
	}
}
