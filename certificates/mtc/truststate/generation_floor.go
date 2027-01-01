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
		localResolution := next.Version > previous.Version && next.Assurance.Mode == generationValidationLocal
		if j == len(next.Heads) || !old.preservedBy(next.Heads[j], localResolution) {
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

// approvedGenerationFloor additionally permits a verified recovery to
// advance H. The local approval names exactly one log and R, and all other
// constraints still pass the ordinary floor check.
func approvedGenerationFloor(previous, next generationSecurity, limits generationRecordLimits, r *CheckpointResolution) error {
	if next.Version > previous.Version {
		// No implicit clearing of a second log in the same approval.
		j := 0
		for _, h := range previous.Heads {
			for j < len(next.Heads) && next.Heads[j].Log < h.Log {
				j++
			}
			if h.Conflict.Size != 0 && j < len(next.Heads) && next.Heads[j].Log == h.Log && next.Heads[j].Conflict.Size == 0 && (r == nil || h.Log != r.Resume.Log) {
				return ErrRollback
			}
		}
	}
	if r == nil || next.Version == previous.Version {
		return generationPreservesFloor(previous, next, limits)
	}
	if next.Version < previous.Version || next.Assurance.Mode != generationValidationLocal || next.head(r.Resume.Log) != r.Resume || next.logState(r.Resume.Log).Conflict.Size != 0 {
		return ErrRollback
	}
	for i, h := range previous.Heads {
		if h.Log != r.Resume.Log {
			continue
		}
		if r.Resume.Size < h.Size || r.Resume.Size == h.Size && r.Resume.Root != h.Root || h.Incomplete || h.Conflict.Size == 0 || !r.matches(h) || r.Resume.Size < h.PMax.Size || r.Resume.Size == h.PMax.Size && h.PMax.Size != 0 && h.PMax.Root != r.Resume.Root {
			return ErrRollback
		}
		previous.Heads = append([]generationHead(nil), previous.Heads...)
		result := next.logState(h.Log)
		expected := h.resolvedHead(*r, next.Digest, result.Attestation)
		if !result.same(expected) {
			return ErrRollback
		}
		previous.Heads[i] = expected
		return generationPreservesFloor(previous, next, limits)
	}
	return ErrRollback
}

// Between the two writes the anchor carries only the digest of the
// approval. Recognize the incomplete pair without granting any use.
// Completion still compares the exact digest and the local resolution.
func interruptedRecovery(previous, next generationSecurity, limits generationRecordLimits) bool {
	if next.Version <= previous.Version || next.Assurance.Mode != generationValidationLocal {
		return false
	}
	for _, h := range previous.Heads {
		if h.Conflict.Size != 0 && next.logState(h.Log).Conflict.Size == 0 {
			r := CheckpointResolution{Resume: next.head(h.Log), Conflict: h.Conflict, Additional: h.Additional, PMax: h.PMax}
			history := next.logState(h.Log).Resolved
			if len(history) == 0 {
				return false
			}
			r.Scope = history[len(history)-1].Scope
			return approvedGenerationFloor(previous, next, limits, &r) == nil
		}
	}
	return false
}
