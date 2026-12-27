// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

func ancillaryFixture(t *testing.T, dir string, engine Engine) {
	t.Helper()
	store, err := nosql.New(string(engine), filepath.Join(dir, backupAux))
	must(t, err)
	must(t, store.CreateTable([]byte("public-fixture")))
	must(t, store.Set([]byte("public-fixture"), []byte("key"), []byte("durable value")))
	must(t, store.Close())
}

// Reconstruct the established archive framing from real files, independently
// of the nosql stream implementation. No storage engine is substituted.
func ancillaryLegacyDigest(t *testing.T, dir string, engine Engine) Digest {
	t.Helper()
	root := filepath.Join(dir, backupAux)
	names := []string{backupAux}
	if engine != Bolt {
		entries, err := os.ReadDir(root)
		must(t, err)
		names = nil
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
	}
	h := sha256.New()
	for _, name := range names {
		path := root
		if engine != Bolt {
			path = filepath.Join(root, name)
		}
		contents, err := os.ReadFile(path)
		must(t, err)
		_, err = h.Write([]byte{1})
		must(t, err)
		must(t, binary.Write(h, binary.BigEndian, uint32(len(name))))
		_, err = h.Write([]byte(name))
		must(t, err)
		must(t, binary.Write(h, binary.BigEndian, uint32(8)))
		must(t, binary.Write(h, binary.BigEndian, uint64(len(contents))))
		_, err = h.Write(contents)
		must(t, err)
	}
	return Digest(h.Sum(nil))
}

func verifyAncillaryValue(t *testing.T, dir string, engine Engine) {
	t.Helper()
	rows, err := nosql.ReadPrivateSnapshot(t.Context(), string(engine), filepath.Join(dir, backupAux), database.SnapshotLimits{
		MaxRows: 2, MaxBytes: 1024,
	})
	must(t, err)
	if string(rows["public-fixture"]["key"]) != "durable value" {
		t.Fatal("copied native store lost its value")
	}
}

func TestAncillaryCopyRealStores(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		root := t.TempDir()
		source, target := filepath.Join(root, "source"), filepath.Join(root, "target")
		must(t, makeSite(source))
		must(t, makeSite(target))
		ancillaryFixture(t, source, engine)
		want := ancillaryLegacyDigest(t, source, engine)
		got, err := copyAncillary(t.Context(), source, target, engine, backupLimits())
		must(t, err)
		if got != want || ancillaryLegacyDigest(t, source, engine) != want || ancillaryLegacyDigest(t, target, engine) != want {
			t.Fatal("archive framing or physical bytes changed")
		}
		if engine != Bolt && !privateDir(filepath.Join(target, backupAux)) {
			t.Fatal("copied directory is not private")
		}
		if _, err := copyAncillary(t.Context(), source, target, engine, backupLimits()); err == nil {
			t.Fatal("existing target accepted")
		}
		if ancillaryLegacyDigest(t, target, engine) != want {
			t.Fatal("refused copy changed the existing target")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := copyAncillary(ctx, source, "", engine, backupLimits()); !errors.Is(err, context.Canceled) {
			t.Fatal("lost cancellation diagnostic", err)
		}
		tight := backupLimits()
		tight.MaxBytes = 1
		refused := filepath.Join(root, "refused")
		must(t, makeSite(refused))
		if _, err := copyAncillary(t.Context(), source, refused, engine, tight); err == nil {
			t.Fatal("byte bound ignored")
		}
		if _, err := os.Lstat(filepath.Join(refused, backupAux)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed copy retained a partial target", err)
		}
		verifyAncillaryValue(t, target, engine)
	})
}

func TestAncillaryFreezeRestore(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		site := initFixture(t, engine)
		store := site.open(t)
		guardIssuer(t, store, site)
		must(t, store.Close())
		ancillaryFixture(t, site.dir, engine)
		want := ancillaryLegacyDigest(t, site.dir, engine)
		parent := t.TempDir()
		archive, target := filepath.Join(parent, "archive"), filepath.Join(parent, "target")
		frozen, err := FreezeBackup(t.Context(), site.dir, archive, site.c, backupLimits())
		must(t, err)
		if frozen.Ancillary != want {
			t.Fatal("frozen inventory changed its ancillary binding")
		}
		must(t, BeginRestore(t.Context(), archive, target, frozen, uuid.New(), backupLimits()))
		if ancillaryLegacyDigest(t, target, engine) != want {
			t.Fatal("restoration changed the physical archive")
		}
		verifyAncillaryValue(t, target, engine)
	})
}
