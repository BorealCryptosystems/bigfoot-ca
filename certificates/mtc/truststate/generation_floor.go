// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"encoding/binary"
)

// generationPreservesFloor compares already validated durable records. It is
// not a consistency-proof verifier and cannot authorize new checkpoint roots.
// Preparation must verify those proofs before publishing either record.
func generationPreservesFloor(previous, next generationSecurity, limits generationRecordLimits) error {
	// A new policy can coalesce old ranges and lower its range count limit.
	// Validate the old record under its own bounded shape, then require the
	// new record to fit its new limits and contain every old protected range.
	oldLimits := generationRecordLimits{MaxHeads: max(1, len(previous.Heads)), MaxRanges: len(previous.Ranges)}
	if err := previous.validate(oldLimits); err != nil {
		return err
	}
	if err := next.validate(limits); err != nil {
		return err
	}
	if previous.Identity != next.Identity || next.Version < previous.Version {
		return ErrRollback
	}
	if next.Version == previous.Version &&
		(next.Digest != previous.Digest || next.Assurance != previous.Assurance ||
			next.Revocation != previous.Revocation || !equalGenerationRanges(previous.Ranges, next.Ranges)) {
		return ErrRollback
	}
	if previous.CRL != nil && (next.CRL == nil || next.CRL.Number < previous.CRL.Number ||
		next.CRL.Number == previous.CRL.Number && next.CRL.DERHash != previous.CRL.DERHash) {
		return ErrRollback
	}
	// Sorted log identifiers permit one bounded pass. Omitted historical heads
	// are rejected, including those outside a later generation's active range.
	j := 0
	for _, old := range previous.Heads {
		for j < len(next.Heads) && next.Heads[j].Log < old.Log {
			j++
		}
		if j == len(next.Heads) || next.Heads[j].Log != old.Log || next.Heads[j].Size < old.Size ||
			next.Heads[j].Size == old.Size && next.Heads[j].Root != old.Root {
			return ErrRollback
		}
	}
	// Canonical coalesced ranges mean each old interval must be contained in
	// one new interval; two adjacent intervals cannot masquerade as coverage.
	j = 0
	for _, old := range previous.Ranges {
		var start [9]byte
		binary.BigEndian.PutUint64(start[1:], old.Start)
		for j < len(next.Ranges) && bytes.Compare(next.Ranges[j].End[:], start[:]) <= 0 {
			j++
		}
		if j == len(next.Ranges) || next.Ranges[j].Start > old.Start ||
			bytes.Compare(next.Ranges[j].End[:], old.End[:]) < 0 {
			return ErrRollback
		}
	}
	return nil
}

func equalGenerationRanges(first, second []generationRange) bool {
	if len(first) != len(second) {
		return false
	}
	for i := range first {
		if first[i] != second[i] {
			return false
		}
	}
	return true
}
