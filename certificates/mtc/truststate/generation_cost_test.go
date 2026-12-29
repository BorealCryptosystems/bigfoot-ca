// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package truststate

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"runtime"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql/database"
)

// This bounded measurement records observed costs, not an acceptance threshold
// or deployment SLA. Crypto, parsing, both durable domains and relative
// verification remain enabled. Setup and producer signing are outside timing.
func TestGenerationTransitionCost(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			f := newGenerationUsageFixtureAt(t, time.Now().UTC().Truncate(time.Second))
			pair := openGenerationTestPair(t, driver)
			store, err := OpenGenerationForUpdate(t.Context(), pair.configuration.db, pair.anchor.db, f.document.Instance, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			installUsageGeneration(t, store, f.document, []GenerationLogEvidence{f.evidence}, f.now)
			first := f.keys[1]
			second, err := mldsa.GenerateKey(mldsa.MLDSA44())
			if err != nil {
				t.Fatal(err)
			}
			for iteration := range 7 {
				f.document.PolicyVersion++
				mirror := second
				id := byte(3)
				if iteration%2 != 0 {
					mirror, id = first, 2
				}
				f.keys[1] = mirror
				f.document.Cosigners[1].ID = []byte{id}
				f.document.Cosigners[1].Public = mirror.Public().(*mldsa.PublicKey).Bytes()
				f.evidence = f.signedEvidence(t, 1, f.evidence.Root)
				payload, approval, proof := localGenerationInput(t, f.document, []GenerationLogEvidence{f.evidence}, f.now)
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				started := time.Now()
				prepared, err := store.PrepareLocalGeneration(t.Context(), payload, approval, proof, time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				if _, err = store.ApplyGeneration(t.Context(), prepared, time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
				view, err := store.OpenVerifier(t.Context(), 1, nil, time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err = view.VerifyLandmarkRelative(t.Context(), f.relative, time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
				elapsed := time.Since(started)
				runtime.ReadMemStats(&after)
				encoded, err := json.Marshal(map[string]any{
					"kind": "transition", "driver": driver, "iteration": iteration + 1,
					"nanoseconds": elapsed.Nanoseconds(), "process_allocated_bytes": after.TotalAlloc - before.TotalAlloc,
					"payload_bytes": len(payload), "proof_bytes": len(proof), "retained_subtrees": 1, "cosigners": 2,
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Log(string(encoded))
			}
		})
	}
}

// Record cost is serialization only. It must not be represented as a complete
// maximum-size policy transition or as validation of 65535 actual journals.
func TestGenerationRecordCost(t *testing.T) {
	record := generationRecordFixture()
	limits := generationRecordLimits{MaxHeads: math.MaxUint16}
	limits.MaxRanges = (database.MaxBoundedGetValueBytes - generationRecordFixedBytes - generationHeadBytes*limits.MaxHeads) / generationRangeBytes
	record.Heads = make([]generationHead, limits.MaxHeads)
	for i := range record.Heads {
		record.Heads[i] = generationHead{Log: uint16(i + 1), Size: 1, Root: [32]byte{1}}
	}
	record.Ranges = make([]generationRange, limits.MaxRanges)
	for i := range record.Ranges {
		start := uint64(1)<<48 | uint64(i*2)
		record.Ranges[i].Start = start
		binary.BigEndian.PutUint64(record.Ranges[i].End[1:], start+1)
	}
	for iteration := range 7 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		started := time.Now()
		encoded, err := encodeGenerationSecurity(record, limits)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := decodeGenerationSecurity(encoded, limits)
		if err != nil || len(decoded.Heads) != limits.MaxHeads || len(decoded.Ranges) != limits.MaxRanges {
			t.Fatal("record round trip", err)
		}
		elapsed := time.Since(started)
		runtime.ReadMemStats(&after)
		report, err := json.Marshal(map[string]any{
			"kind": "record-codec", "iteration": iteration + 1, "nanoseconds": elapsed.Nanoseconds(),
			"process_allocated_bytes": after.TotalAlloc - before.TotalAlloc, "encoded_bytes": len(encoded),
			"heads": limits.MaxHeads, "ranges": limits.MaxRanges,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Log(string(report))
	}
}
