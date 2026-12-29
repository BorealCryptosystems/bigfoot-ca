// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func TestGenerationPreservesSecurityFloor(t *testing.T) {
	limits := generationRecordLimits{MaxHeads: 3, MaxRanges: 3}
	previous := generationRecordFixture()
	if err := generationPreservesFloor(previous, previous, limits); err != nil {
		t.Fatal("same durable state refused", err)
	}
	mutations := map[string]func(*generationSecurity){
		"identity":                func(v *generationSecurity) { v.Identity[0] ^= 1 },
		"same-version-digest":     func(v *generationSecurity) { v.Digest[0] ^= 1 },
		"same-version-assurance":  func(v *generationSecurity) { v.Assurance.Mode = generationValidationDelegated },
		"same-version-revocation": func(v *generationSecurity) { v.Revocation = generationRevocationNotRequired },
		"crl-removed":             func(v *generationSecurity) { v.CRL = nil },
		"crl-rollback":            func(v *generationSecurity) { v.CRL.Number-- },
		"crl-substitution":        func(v *generationSecurity) { v.CRL.DERHash[0] ^= 1 },
		"head-removed":            func(v *generationSecurity) { v.Heads = nil },
		"head-root-substitution":  func(v *generationSecurity) { v.Heads[0].Root[0] ^= 1 },
		"head-rollback": func(v *generationSecurity) {
			v.Heads[0].Size = 0
			v.Heads[0].Root = merkle.EmptyHash()
		},
		"range-removed": func(v *generationSecurity) { v.Ranges = nil },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			next := generationRecordFixture()
			mutate(&next)
			if err := generationPreservesFloor(previous, next, limits); !errors.Is(err, ErrRollback) {
				t.Fatalf("lost floor accepted: %v", err)
			}
		})
	}
	next := generationRecordFixture()
	next.Version = 4 // Source versions may skip versions not received locally.
	next.Digest[0] ^= 1
	next.Assurance = generationAssurance{Mode: generationValidationDelegated, SPKI: [32]byte{4}}
	next.Revocation = generationRevocationNotRequired
	next.Ranges[0].Start = 0
	next.Heads = append(next.Heads, generationHead{Log: 9, Root: merkle.EmptyHash()})
	if err := generationPreservesFloor(previous, next, limits); err != nil {
		t.Fatal("approved higher version preserving all floors refused", err)
	}
	if err := generationPreservesFloor(next, previous, limits); !errors.Is(err, ErrRollback) {
		t.Fatal("previous version accepted", err)
	}
	next.CRL = nil
	if err := generationPreservesFloor(previous, next, limits); !errors.Is(err, ErrRollback) {
		t.Fatal("not-required mode removed an acquired CRL floor", err)
	}
	if err := generationPreservesFloor(previous, previous, generationRecordLimits{MaxHeads: 1, MaxRanges: 0}); err == nil {
		t.Fatal("reduced budget discarded a required interval")
	}
}

func TestGenerationFloorRangeContainment(t *testing.T) {
	rangeOf := func(start, end uint64) generationRange {
		value := generationRange{Start: start}
		binary.BigEndian.PutUint64(value.End[1:], end)
		return value
	}
	limits := generationRecordLimits{MaxHeads: 1, MaxRanges: 3}
	previous := generationRecordFixture()
	previous.Ranges = []generationRange{rangeOf(2, 4), rangeOf(8, 12)}
	for _, candidate := range []struct {
		name     string
		ranges   []generationRange
		accepted bool
	}{
		{name: "coalesced", ranges: []generationRange{rangeOf(1, 13)}, accepted: true},
		{name: "extra-first", ranges: []generationRange{rangeOf(0, 1), rangeOf(2, 4), rangeOf(8, 12)}, accepted: true},
		{name: "missing-first", ranges: []generationRange{rangeOf(8, 12)}},
		{name: "missing-last", ranges: []generationRange{rangeOf(2, 4)}},
		{name: "left-gap", ranges: []generationRange{rangeOf(3, 13)}},
		{name: "right-gap", ranges: []generationRange{rangeOf(1, 11)}},
		{name: "split-gap", ranges: []generationRange{rangeOf(1, 9), rangeOf(10, 13)}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			next := generationRecordFixture()
			next.Version = 2
			next.Ranges = candidate.ranges
			err := generationPreservesFloor(previous, next, limits)
			if candidate.accepted && err != nil || !candidate.accepted && !errors.Is(err, ErrRollback) {
				t.Fatalf("containment result: %v", err)
			}
		})
	}
	next := generationRecordFixture()
	next.Version++
	next.Ranges = []generationRange{rangeOf(1, 13)}
	if err := generationPreservesFloor(previous, next, generationRecordLimits{MaxHeads: 1, MaxRanges: 1}); err != nil {
		t.Fatal("smaller approved range budget rejected a covering coalesced range", err)
	}
}
