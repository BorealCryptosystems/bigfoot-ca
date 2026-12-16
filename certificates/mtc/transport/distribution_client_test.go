// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"fmt"
	"reflect"
	"testing"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type referenceHashReader struct {
	tree *merkle.Tree
}

func (reader referenceHashReader) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	result := make([]tlog.Hash, len(indexes))
	for i, index := range indexes {
		level, number := tlog.SplitStoredHashIndex(index)
		if level < 0 || level > 48 || number < 0 {
			return nil, fmt.Errorf("invalid stored hash index %d", index)
		}
		span := uint64(1) << level
		start := uint64(number) * span
		hash, err := reader.tree.SubtreeHash(start, start+span)
		if err != nil {
			return nil, err
		}
		result[i] = tlog.Hash(hash)
	}
	return result, nil
}

func TestRemoteSubtreeAndConsistencyAgainstReference(t *testing.T) {
	entries := make([][]byte, 300)
	for i := range entries {
		entries[i] = []byte{byte(i >> 8), byte(i)}
	}
	for _, size := range []uint64{1, 2, 3, 255, 256, 257, 300} {
		tree, err := merkle.NewTree(entries[:size], 300)
		if err != nil {
			t.Fatal(err)
		}
		reader := referenceHashReader{tree: tree}
		for _, interval := range [][2]uint64{{0, size}, {0, 1},
			{size - 1, size}} {
			got, err := remoteHashRange(reader, interval[0], interval[1])
			want, referenceErr := tree.SubtreeHash(interval[0], interval[1])
			if err != nil || referenceErr != nil || got != want {
				t.Fatalf("subtree size=%d interval=%v: %v, %v",
					size, interval, err, referenceErr)
			}
		}
		for _, old := range []uint64{1, 2, 3, 127, 255, 256, 299} {
			if old > size {
				continue
			}
			got, err := remoteConsistencyPath(reader, 0, size, 0, old, true)
			want, referenceErr := tree.ConsistencyProof(0, old, size)
			if err != nil || referenceErr != nil ||
				!reflect.DeepEqual(got, want) {
				t.Fatalf("consistency old=%d size=%d: %v, %v",
					old, size, err, referenceErr)
			}
		}
	}
}
