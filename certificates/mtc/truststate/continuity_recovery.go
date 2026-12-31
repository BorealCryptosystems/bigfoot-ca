// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// prepareRecovery is called only for a newer locally approved document.
// Its digest binds the exact R and the complete outstanding conflict record.
// The first evidence item authenticates R. Remaining items use the usual
// retained-log order. A resolution cannot also install a different target
// for the same log.
func (prepared *PreparedGeneration) prepareRecovery(ctx context.Context, d TrustGenerationV1, logs []GenerationLogEvidence, now time.Time) (int, error) {
	r := d.Resolution
	h := prepared.security.logState(r.Resume.Log)
	if h.Incomplete || h.Conflict.Size == 0 || !r.matches(h) {
		return 0, ErrState
	}
	for _, log := range d.Logs {
		if log.Number == h.Log && len(log.Retained) != 0 {
			return 0, ErrState
		}
	}
	// With no committed H, resolution still needs an authenticated R and
	// the independently approved first-use policy.
	if len(logs) == 0 || (h.Size == 0 && !d.Continuity.AllowBootstrap) {
		return 0, ErrContinuityProof
	}
	e := logs[0]
	if e.Number != r.Resume.Log || e.Root != r.Resume.Root || e.Size != r.Resume.Size || e.LDP != nil || len(e.Subtrees) != 0 {
		return 0, ErrState
	}
	current, err := prepared.installedTargetPolicy("files", now)
	if err != nil {
		return 0, err
	}
	if h.Size == 0 && !current.Continuity.AllowBootstrap {
		return 0, ErrState
	}
	prior := current.freshness("files")
	if err := authenticateGenerationTarget(ctx, current, e, now, &prior); err != nil {
		return 0, err
	}
	if c, found := h.conflictsWith(e, GenerationHead{}); found {
		// A newly authenticated opinion changes the basis of the approval.
		v := GenerationVerifier{store: prepared.owner, security: prepared.security, log: h.Log}
		return 0, v.preserveConflict(ctx, c, nil)
	}
	f := d.freshness("files")
	if err := authenticateGenerationTarget(ctx, d, e, now, &f); err != nil {
		return 0, err
	}
	if !recoveryLinks(h, r.Resume, e.PreviousConsistency, e.Partition) {
		return 0, ErrContinuityProof
	}
	prepared.window = &generationTimeWindow{start: f.starts, end: f.expires}
	prepared.window.limitEnd(time.Unix(d.ExpiresAt, 0))
	prepared.window.limitStart(prior.starts)
	prepared.window.limitEnd(prior.expires)
	prepared.window.limitEnd(time.Unix(current.ExpiresAt, 0))
	for i := range prepared.security.Heads {
		if prepared.security.Heads[i].Log == h.Log {
			prepared.security.Heads[i] = generationHead{Log: h.Log, Size: e.Size, Root: e.Root}
			return 1, nil
		}
	}
	return 0, ErrState
}

// PreviousConsistency proves H -> R. The optional compact partition
// proves Pmax -> R. Neither original fork has to be selected.
func recoveryLinks(h generationHead, r GenerationHead, fromH []merkle.Hash, partition *merkle.Partition) bool {
	if h.Size == 0 {
		return !h.Incomplete && h.validConflict() && h.Conflict.Size != 0 && h.Log == r.Log && r.Size > 0 &&
			len(fromH) == 0 && partition == nil && h.Root == merkle.EmptyHash()
	}
	if partition == nil {
		return preservesValidatedPrefixes(h, r, fromH, nil)
	}
	return !h.Incomplete && h.validConflict() && h.PMax.Size != 0 && r.Size > h.PMax.Size &&
		prefixLink(GenerationHead{Log: h.Log, Size: h.Size, Root: h.Root}, r, fromH) &&
		partition.Verify(h.PMax.Size, h.PMax.Root, r.Size, r.Root) == nil
}

// Use the same journal and ordered cuts as normal checkpoint delivery.
// The compact proof is public. It never vouches for the recovery decision.
func buildRecoveryPath(ctx context.Context, d TrustGenerationV1, source GenerationTreeSource, h generationHead, e *GenerationLogEvidence, now time.Time) error {
	r := d.Resolution
	h.Conflict, h.Additional, h.PMax, h.Incomplete = r.Conflict, r.Additional, r.PMax, r.Incomplete
	f := d.freshness("files")
	if err := authenticateGenerationTarget(ctx, d, *e, now, &f); err != nil {
		return err
	}
	if h.PMax.Size != 0 && r.Resume.Size > h.PMax.Size {
		ranges, ok := source.(interface {
			RangeHash(uint64, uint64) (merkle.Hash, error)
		})
		if !ok {
			return ErrContinuityProof
		}
		p, err := merkle.BuildPartition([]uint64{0, h.PMax.Size, r.Resume.Size}, func(a, b uint64) (merkle.Hash, error) {
			if err := ctx.Err(); err != nil {
				return merkle.Hash{}, err
			}
			return ranges.RangeHash(a, b)
		})
		if err != nil {
			return err
		}
		e.Partition = &p
	}
	if !recoveryLinks(h, r.Resume, e.PreviousConsistency, e.Partition) {
		return ErrContinuityProof
	}
	return ctx.Err()
}
