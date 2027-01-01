// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

// CapturedHead identifies the immutable predecessor of a local verifier.
// Neither an endpoint nor a caller can change the persisted predecessor.
func (view *GenerationVerifier) CapturedHead() ([32]byte, GenerationHead) {
	if view == nil {
		return [32]byte{}, GenerationHead{}
	}
	return view.security.Identity, view.security.head(view.log)
}
func (s generationSecurity) head(log uint16) GenerationHead {
	for _, h := range s.Heads {
		if h.Log == log {
			return GenerationHead{Log: h.Log, Size: h.Size, Root: h.Root}
		}
	}
	return GenerationHead{Log: log, Root: merkle.EmptyHash()}
}

// CheckpointSubmission identifies the effect of a verified local submission.
// The zero value never denotes success.
type CheckpointSubmission uint8

const (
	HeadAdvanced CheckpointSubmission = iota + 1
	HeadConfirmedSameSize
)

// SubmitCheckpoint takes canonical GenerationLiveEvidenceV1 with source
// files, no landmark and no subtree proof. Policy installation is separate.
// An uncertain publication must be inspected, never blindly repeated.
func (view *GenerationVerifier) SubmitCheckpoint(ctx context.Context, data []byte) error {
	_, err := view.SubmitCheckpointWithResult(ctx, data)
	return err
}

// SubmitCheckpointWithResult accepts the same package as SubmitCheckpoint.
// It distinguishes publishing a new head from confirming the current one.
// HeadAdvanced with ErrHeadAdvanced means both writes completed but
// subsequent validation failed. The caller must withhold application use.
// With a zero status, inspect the pair before any further submission.
func (view *GenerationVerifier) SubmitCheckpointWithResult(ctx context.Context, data []byte) (CheckpointSubmission, error) {
	received := time.Now().UTC()
	for attempt := 0; ; attempt++ {
		var outcome CheckpointSubmission
		_, err := view.admit(ctx, data, nil, 24*time.Hour, time.Hour, time.Now().UTC(), admitReference, &outcome, attempt, received)
		if !retryAdmission(err) || attempt+1 >= admissionAttempts {
			return outcome, err
		}
	}
}

func retryAdmission(err error) bool {
	return !errors.Is(err, ErrGenerationIncomplete) && !errors.Is(err, ErrGenerationObservationFailed) && !errors.Is(err, ErrDivergence) && (errors.Is(err, ErrHeadConflict) || errors.Is(err, database.ErrTransactionAborted))
}

func (view *GenerationVerifier) suspend(ctx context.Context, before capturedGenerationPair, current generationCurrent, d TrustGenerationV1, c HeadConflict, f generationCheckpointFreshness) error {
	if !c.valid() || c.Size == 0 || view.log == 0 || view.security.Identity != current.security.Identity {
		return ErrState
	}
	next := current.security
	next.Heads = append([]generationHead(nil), next.Heads...)
	i := sort.Search(len(next.Heads), func(i int) bool { return next.Heads[i].Log >= view.log })
	if i == len(next.Heads) || next.Heads[i].Log != view.log {
		next.Heads = append(next.Heads, generationHead{})
		copy(next.Heads[i+1:], next.Heads[i:])
		next.Heads[i] = generationHead{Log: view.log, Root: merkle.EmptyHash()}
	}
	if !next.Heads[i].observe(c) {
		return ErrDivergence
	}
	// Additional views share the existing NoSQL value budget. Preserve the
	// initial pair and durably disable exceptions rather than dropping a view.
	{
		limits := d.recordLimits(next.Heads)
		required, err := limits.viewCapacity(next.Heads)
		minimum, _ := limits.maxBytes()
		if err != nil || required > max(minimum, view.store.pair.anchor.maxPolicy) {
			h := &next.Heads[i]
			*h = current.security.logState(view.log)
			if h.Size == 0 {
				h.Root = merkle.EmptyHash()
			}
			h.Incomplete = true
		}
	}
	prep := PreparedGeneration{pair: view.store.pair, before: before, security: next, payload: current.policy.Payload}
	if err := prep.configureLimits(d); err != nil {
		return err
	}
	if f.expires.IsZero() {
		if err := prep.pair.publish(ctx, before, next, current.policy.Payload); err != nil {
			return err
		}
		return ErrDivergence
	}
	w := generationTimeWindow{start: f.starts, end: f.expires}
	w.limitStart(view.crlStarts)
	w.limitEnd(view.crlExpires)
	w.limitEnd(view.expires)
	if err := prep.pair.publishWithWindow(ctx, before, next, current.policy.Payload, &w); err != nil {
		return err
	}
	return ErrDivergence
}

// CheckpointResolution is bound to an independently approved local policy
// digest. Resume identifies R. PendingConflict initially proposes H.
// A new approval needs fresh checkpoint evidence for the selected R.
type CheckpointResolution struct {
	Scope      HistoricalScope `json:",omitzero"`
	Resume     GenerationHead
	Conflict   HeadConflict
	Additional []HeadConflict `json:",omitempty"`
	Incomplete bool           `json:",omitempty"`
	PMax       GenerationHead `json:",omitzero"`
}

func (r CheckpointResolution) validRecord() bool {
	h := generationHead{Log: r.Resume.Log, Conflict: r.Conflict, Additional: r.Additional, Incomplete: r.Incomplete}
	return h.validConflict() && r.Scope.valid(r.Resume, h.pairs()) && (r.PMax == (GenerationHead{}) || (r.PMax.Log == r.Resume.Log && r.PMax.Size > 1 && r.PMax.Size < r.Conflict.Size))
}

func (r CheckpointResolution) matches(h generationHead) bool {
	return r.Conflict == h.Conflict && slices.Equal(r.Additional, h.Additional) && r.Incomplete == h.Incomplete && r.PMax == h.PMax
}

// PendingConflict returns public evidence to the local administrator. A
// remote publication cannot propose, clear or approve a resolution.
func (store *GenerationStore) PendingConflict(ctx context.Context, log uint16) (CheckpointResolution, error) {
	if store == nil || log == 0 || store.access != generationAdmin && store.access != generationInspectHeads {
		return CheckpointResolution{}, ErrState
	}
	_, current, _, err := store.currentDocument(ctx, time.Now())
	if err != nil {
		return CheckpointResolution{}, err
	}
	for _, h := range current.security.Heads {
		if h.Log == log && h.frozen() {
			return CheckpointResolution{Resume: current.security.head(log), Conflict: h.Conflict, Additional: slices.Clone(h.Additional), Incomplete: h.Incomplete, PMax: h.PMax}, nil
		}
	}
	return CheckpointResolution{}, ErrState
}
