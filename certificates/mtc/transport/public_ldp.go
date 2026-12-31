// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func activeLDPSubtree(items []ledger.Landmark, now time.Time,
	interval merkle.Interval,
) bool {
	for index := 0; index+1 < len(items); index++ {
		current := items[index]
		previous := items[index+1]
		if !current.ActiveAt(now) || current.Size <= previous.Size {
			continue
		}
		left, right, err := merkle.Cover(previous.Size, current.Size)
		if err == nil && (interval == left || interval == right) {
			return true
		}
	}
	return false
}

func ldpCheckpointFromNote(note []byte, state checkpoint.State,
	config PrivateDistribution, now time.Time, maxAge time.Duration,
) (ldp.Checkpoint, error) {
	if len(note) == 0 || state.Size == 0 ||
		state.Size > merkle.MaxTreeSize || maxAge <= 0 ||
		now.Unix() <= 0 {
		return ldp.Checkpoint{}, errInput
	}
	caName, err := certificate.Name(config.CAID)
	if err != nil {
		return ldp.Checkpoint{}, errInput
	}
	mirrorName, err := certificate.Name(config.MirrorID)
	if err != nil {
		return ldp.Checkpoint{}, errInput
	}
	caState, caSignature, err := cosign.ParseCheckpointNote(note,
		state.Origin, caName, config.CAPublic)
	if err != nil || caState != state {
		return ldp.Checkpoint{}, errInput
	}
	mirrorState, mirrorSignature, err := cosign.ParseCheckpointNote(note,
		state.Origin, mirrorName, config.MirrorPublic)
	if err != nil || mirrorState != state {
		return ldp.Checkpoint{}, errInput
	}
	signatures := []ldp.TimedCosignature{
		{
			ID: config.CAID, Timestamp: caSignature.Timestamp,
			Signature: caSignature.Bytes,
		},
		{
			ID: config.MirrorID, Timestamp: mirrorSignature.Timestamp,
			Signature: mirrorSignature.Bytes,
		},
	}
	for _, signature := range signatures {
		if signature.Timestamp == 0 ||
			signature.Timestamp > uint64(now.Unix()) ||
			now.Sub(time.Unix(int64(signature.Timestamp), 0)) > maxAge {
			return ldp.Checkpoint{}, errInput
		}
	}
	sort.Slice(signatures, func(left, right int) bool {
		if len(signatures[left].ID) != len(signatures[right].ID) {
			return len(signatures[left].ID) < len(signatures[right].ID)
		}
		return bytes.Compare(signatures[left].ID,
			signatures[right].ID) < 0
	})
	return ldp.Checkpoint{
		Size: state.Size, Root: state.Root, Signatures: signatures,
	}, nil
}

// ldpResponse reads only the published immutable prefix. A request never
// signs or contacts the mirror; the note was verified at promotion and is
// checked again here with each signature's own production timestamp.
func (public *PublicDistribution) ldpResponseBase(ctx context.Context,
	snapshot *publicSnapshot, interval merkle.Interval, now time.Time, captured []byte,
) (ldp.Response, []ledger.Landmark, error) {
	if public == nil || ctx == nil || ctx.Err() != nil || snapshot == nil ||
		interval.Start == interval.End ||
		!merkle.ValidSubtree(interval.Start, interval.End) ||
		interval.End > snapshot.state.Size ||
		len(snapshot.note) > public.Source.Limits.MaxResponseBytes {
		return ldp.Response{}, nil, errInput
	}
	checkpoint, err := ldpCheckpointFromNote(snapshot.note, snapshot.state,
		public.Source, now, public.MaxCheckpointAge)
	if err != nil {
		return ldp.Response{}, nil, err
	}
	var latest uint64
	var active []ledger.Landmark
	if captured == nil {
		latest, active, err = public.Source.Journal.ActiveLandmarks(now, public.Source.Limits.MaxActiveLandmarks)
	} else {
		latest, active, err = ledger.ParseActiveLandmarks(captured, now, public.Source.Limits.MaxResponseBytes, public.Source.Limits.MaxActiveLandmarks)
	}
	if err != nil {
		return ldp.Response{}, nil, err
	}
	for _, landmark := range active {
		if landmark.Size > snapshot.state.Size {
			return ldp.Response{}, nil, errors.New("LDP landmark is not published")
		}
	}
	landmarks, err := ledger.MarshalActiveLandmarks(latest, active, now)
	if err != nil || !activeLDPSubtree(active, now, interval) {
		return ldp.Response{}, nil, errInput
	}
	if err := ctx.Err(); err != nil {
		return ldp.Response{}, nil, err
	}
	sourceRoot, err := public.Source.Journal.RangeHash(interval.Start,
		interval.End)
	if err != nil {
		return ldp.Response{}, nil, err
	}
	proof, err := public.Source.Journal.SubtreeConsistencyProof(
		interval.Start, interval.End, snapshot.state.Size)
	if err != nil {
		return ldp.Response{}, nil, err
	}
	response := ldp.Response{
		Landmarks:  landmarks,
		Checkpoint: checkpoint,
		Proofs: []ldp.SubtreeProof{{
			Source: interval, SourceRoot: sourceRoot,
			TargetSize: snapshot.state.Size, TargetRoot: snapshot.state.Root,
			Consistency: proof,
		}},
	}
	if err := ldp.VerifyChain(response, interval, sourceRoot); err != nil {
		return ldp.Response{}, nil, err
	}
	return response, active, nil
}

func (public *PublicDistribution) ldpLimits() ldp.Limits {
	return ldp.Limits{
		MaxResponseBytes:   public.Source.Limits.MaxResponseBytes,
		MaxLandmarkBytes:   min(public.Source.Limits.MaxResponseBytes, (1<<24)-1),
		MaxCheckpointBytes: min(public.Source.Limits.MaxResponseBytes, (1<<24)-1),
		MaxProofs:          3, MaxHashesPerProof: 96, MaxSignatures: 2,
	}
}

func (public *PublicDistribution) ldpResponse(ctx context.Context, snapshot *publicSnapshot, interval merkle.Interval) ([]byte, error) {
	response, _, err := public.ldpResponseBase(ctx, snapshot, interval, time.Now().UTC(), nil)
	if err != nil {
		return nil, err
	}
	return ldp.MarshalResponse(response, public.ldpLimits())
}

// ldpResponseV3 builds certificate and companion proofs against the same captured list.
func (public *PublicDistribution) ldpResponseV3(ctx context.Context, s ledger.LDPSelection, request ldp.RequestV3, id [32]byte) ([]byte, error) {
	snapshot := &publicSnapshot{state: s.State, note: s.Note}
	if request.Subtree.End > s.State.Size {
		return nil, ldp.ErrServerBehind
	}
	now := time.Now().UTC()
	base, active, err := public.ldpResponseBase(ctx, snapshot, request.Subtree, now, s.Landmarks)
	if err != nil {
		return nil, err
	}
	result := ldp.ResponseV3{Landmarks: base.Landmarks, Checkpoint: base.Checkpoint, Certificate: base.Proofs[0], Window: s.Recent, Snapshot: id}
	other, err := ldpCompanionInterval(active, now, request.Subtree)
	if err != nil {
		return nil, err
	}
	if other.Start != other.End {
		root, err := public.Source.Journal.RangeHash(other.Start, other.End)
		if err != nil {
			return nil, err
		}
		path, err := public.Source.Journal.SubtreeConsistencyProof(other.Start, other.End, snapshot.state.Size)
		if err != nil {
			return nil, err
		}
		if !merkle.VerifyConsistency(snapshot.state.Size, other.Start, other.End, path, root, snapshot.state.Root) {
			return nil, errInput
		}
		result.Companion = &ldp.SubtreeProof{Source: other, SourceRoot: root, TargetSize: snapshot.state.Size, TargetRoot: snapshot.state.Root, Consistency: path}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ldp.MarshalResponseV3(result, public.ldpLimits())
}

func ldpCompanionInterval(active []ledger.Landmark, now time.Time, source merkle.Interval) (merkle.Interval, error) {
	for i := len(active) - 2; i >= 0; i-- {
		if !active[i].ActiveAt(now) || active[i].Size <= active[i+1].Size {
			continue
		}
		left, right, err := merkle.Cover(active[i+1].Size, active[i].Size)
		if err != nil {
			return merkle.Interval{}, err
		}
		if source == left {
			return right, nil
		}
		if source == right {
			return left, nil
		}
	}
	return merkle.Interval{}, errInput
}
