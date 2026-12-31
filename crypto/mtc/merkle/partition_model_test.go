// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package merkle

import (
	"encoding/json"
	"math/bits"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestPartitionParallelReaders(t *testing.T) {
	o := partitionOracle{}
	p := partitionFor(t, []uint64{0, 7, 18, 77}, o.read)
	old, target := o.mth(0, 7), o.mth(0, 77)
	var g sync.WaitGroup
	for range 32 {
		g.Go(func() {
			nodes, err := p.FrontierAt(7, old, 77, target)
			if err != nil || len(nodes) != 3 {
				t.Error("frontier", err)
				return
			}
			nodes[0][0] ^= 1
			if p.Verify(7, old, 77, target) != nil {
				t.Error("cache aliases input")
			}
		})
	}
	g.Wait()
}

func TestPartitionDirectBoundWithFloor(t *testing.T) {
	// Each of 512 leaves needs at most one node, before adding a 48-node
	// prefix and at most two suffix nodes per level. Exercise all 512 offsets
	// of the retention floor in blocks at both ends and near carry boundaries.
	for _, j := range []uint64{0, 1, 2, 1<<38 - 1, 1 << 38, MaxTreeSize/512 - 1, MaxTreeSize / 512} {
		for delta := range uint64(512) {
			floor := j*512 + delta
			if floor >= MaxTreeSize {
				continue
			}
			var m [64]byte
			for x := max(1, floor); x < min(j*512+512, MaxTreeSize); x++ {
				m[x%512/8] |= 1 << (x % 8)
			}
			for _, compact := range []bool{false, true} {
				if compact && min(j*512+512, MaxTreeSize)-max(1, floor) < 2 {
					continue
				}
				cuts, err := ArchiveCuts(j, MaxTreeSize, floor, m, compact)
				if err != nil {
					t.Fatal(err)
				}
				count, err := PartitionHashCount(cuts)
				if err != nil || count > 656 || len(cuts) > 515 {
					t.Fatal("archive bound", j, floor, count, err)
				}
			}
		}
	}
	if _, err := ExtendFrontier(0, EmptyHash(), nil, 0, EmptyHash(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtendFrontier(0, EmptyHash(), nil, 0, EmptyHash(), []Hash{{}}); err != ErrProof {
		t.Fatal("extra suffix")
	}
	if _, err := ExtendFrontier(0, EmptyHash(), nil, MaxTreeSize, Hash{}, make([]Hash, 97)); err != ErrProof {
		t.Fatal("long suffix")
	}
}

func TestPartitionAnnualGeometry(t *testing.T) {
	const start, n, intervals = 500000, 5500000, 105120
	marks := map[uint64][64]byte{}
	var intervalBytes int
	var windows [2]int
	var sizes []uint64
	count := func(cuts []uint64) int {
		nodes, err := PartitionHashCount(cuts)
		if err != nil {
			t.Fatal("geometry", err)
		}
		return nodes * 32
	}
	for i := range uint64(intervals + 1) {
		h := start + i*(n-start)/intervals
		m := marks[h/512]
		m[h%512/8] |= 1 << (h % 8)
		marks[h/512] = m
		if i > 0 {
			old := sizes[len(sizes)-1]
			intervalBytes += count([]uint64{0, old, h}) - 32*bits.OnesCount64(old)
		}
		sizes = append(sizes, h)
		for k, w := range []int{4, 12} {
			if i < uint64(w) {
				continue
			}
			cuts, err := WindowCuts(sizes[max(0, len(sizes)-13):], w)
			if err != nil {
				t.Fatal(err)
			}
			windows[k] += count(cuts) + 5 + 6*len(cuts)
		}
	}
	var blocks int
	var encoded, model [2]int
	var prefix int
	for j := uint64((start + 511) / 512); j < n/512; j++ {
		blocks++
		pre := 32 * bits.OnesCount64(j)
		prefix += pre
		for k, compact := range []bool{true, false} {
			cuts, err := ArchiveCuts(j, n, 0, marks[j], compact)
			if err != nil {
				t.Fatal("unexpected cohort", j, err)
			}
			raw := count(cuts)
			encoded[k] += 112 + 5 + 6*len(cuts) + raw
			model[k] += 64 + raw - pre
		}
	}
	if blocks != 9765 || intervalBytes != 18555520 || windows != [2]int{116062181, 269528045} || model != [2]int{24060032, 165495200} || prefix != 2080640 || encoded != [2]int{27522019, 198267235} {
		t.Fatal("annual model", blocks, intervalBytes, windows, model, prefix, encoded)
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "mtc-continuity", "vectors", "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	var oracle struct {
		Model struct {
			Compact   float64 `json:"wire_compact_mean_bytes"`
			Universal float64 `json:"wire_universal_mean_bytes"`
		} `json:"model"`
	}
	if err := json.Unmarshal(data, &oracle); err != nil {
		t.Fatal(err)
	}
	if float64(encoded[0])/float64(blocks) != oracle.Model.Compact || float64(encoded[1])/float64(blocks) != oracle.Model.Universal {
		t.Fatal("wire estimates differ from the independent oracle", encoded, blocks, oracle.Model)
	}
	t.Logf("%d intervals, %d blocks, mean encoded objects compact %.3f universal %.3f bytes", intervals, blocks, float64(encoded[0])/float64(blocks), float64(encoded[1])/float64(blocks))
}
