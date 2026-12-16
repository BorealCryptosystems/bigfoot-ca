// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

func FuzzC2SPTilePath(f *testing.F) {
	for _, path := range []string{
		"000", "001.p/44", "x001/000", "000.p/0", "000.p/256",
		"000/", "/000", "000/../001", "x000/000", "01",
	} {
		f.Add(path)
	}
	f.Fuzz(func(t *testing.T, path string) {
		if len(path) > 128 {
			return
		}
		index, width, ok := parseTileIndex(strings.Split(path, "/"))
		if !ok {
			return
		}
		canonical := tileIndexPath(index)
		if width != 256 {
			canonical += ".p/" + strconv.FormatUint(uint64(width), 10)
		}
		if path != canonical {
			t.Fatalf("noncanonical tile path accepted: %q as %q", path, canonical)
		}
	})
}

func FuzzC2SPEntryPackage(f *testing.F) {
	for _, body := range [][]byte{
		{}, {0, 1, 1, 0}, {0, 1, 1, 0, 0}, {255, 255},
	} {
		f.Add(body, uint8(1))
	}
	f.Fuzz(func(t *testing.T, body []byte, count uint8) {
		if len(body) > 64*1024 || count == 0 || count > 2 {
			return
		}
		entries, proof, err := readPackage(bytes.NewReader(body), uint64(count))
		if err == nil && (len(entries) != int(count) || len(proof) > 63) {
			t.Fatalf("invalid parsed package: %d entries, %d hashes",
				len(entries), len(proof))
		}
	})
}
