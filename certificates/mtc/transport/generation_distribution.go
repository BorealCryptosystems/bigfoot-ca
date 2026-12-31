// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// GenerationDistributionLimits bound the existing C2SP resource reads and
// evidence encoding. Byte limits count decoded bytes; ages are durations.
// There are no defaults or automatic retries. MaxActiveLandmarks is at most
// 256, shared with generation policies. Public entry bundles are bounded
// separately when that distribution mode is selected.
type GenerationDistributionLimits struct {
	MaxCheckpointBytes  int64
	MaxLandmarkBytes    int64
	MaxActiveLandmarks  int
	MaxTileRequests     int
	MaxPolicyBytes      int
	MaxEntryBundleBytes int64
	MaxCheckpointAge    time.Duration
	MaxFutureSkew       time.Duration
}

func (limits GenerationDistributionLimits) validate() error {
	if limits.MaxCheckpointBytes <= 0 || limits.MaxCheckpointBytes >= math.MaxInt ||
		limits.MaxLandmarkBytes <= 0 || limits.MaxLandmarkBytes >= math.MaxInt ||
		limits.MaxActiveLandmarks <= 0 || limits.MaxActiveLandmarks > 256 ||
		limits.MaxTileRequests <= 0 || limits.MaxPolicyBytes <= 0 || limits.MaxPolicyBytes > 4<<20 ||
		limits.MaxCheckpointAge <= 0 || limits.MaxFutureSkew < 0 {
		return errInput
	}
	return nil
}

// GenerationDistributionClient reads the existing private C2SP routes over
// an explicitly configured mTLS client. It never opens legacy trust stores,
// changes a generation, or selects a different acquisition mode on failure.
type GenerationDistributionClient struct {
	State     *truststate.GenerationStore
	RPC       *Client
	LogNumber uint16
	Limits    GenerationDistributionLimits
}

// FetchTrustedSubtree acquires current proof material for index from the
// selected log. crlDER is the separately configured local/published CRL, never
// a CRL from the generation document. It is checked and anchored explicitly
// before the verifier is opened. New checkpoint heads are persisted only
// after complete quorum, consistency and landmark checks.
func (client GenerationDistributionClient) FetchTrustedSubtree(ctx context.Context, index uint64, crlDER []byte) (*truststate.GenerationLiveSubtree, error) {
	return client.fetchObserved(ctx, index, crlDER, (*truststate.GenerationVerifier).DistributionObservation)
}

func (client GenerationDistributionClient) fetchObserved(ctx context.Context, index uint64, crlDER []byte, observe observeDistribution) (*truststate.GenerationLiveSubtree, error) {
	if ctx == nil || client.State == nil || client.RPC == nil || client.RPC.public ||
		client.LogNumber == 0 || index >= merkle.MaxTreeSize || client.Limits.validate() != nil {
		return nil, errInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, client.RPC.options.Timeout)
	defer cancel()
	now := time.Now().UTC()
	selected, err := client.State.ReadGeneration(ctx, now)
	if err != nil {
		return nil, err
	}
	if !selected.Document.AllowsSource("c2sp-private") {
		return nil, errInput
	}
	if selected.Document.Revocation == "crl" {
		if _, err := client.State.RefreshGenerationCRL(ctx, selected.Version, selected.Digest, crlDER, now); err != nil {
			return nil, err
		}
	}
	view, err := client.State.OpenVerifier(ctx, client.LogNumber, crlDER, now)
	if err != nil {
		return nil, err
	}
	snapshot, err := view.Snapshot(ctx, now)
	if err != nil {
		return nil, err
	}
	if snapshot.Version != selected.Version || snapshot.Digest != selected.Digest {
		return nil, truststate.ErrGenerationChanged
	}
	reader := generationResourceReader(client.RPC, client.LogNumber, client.Limits)
	note, err := reader.read(ctx, "/"+strconv.FormatUint(uint64(client.LogNumber), 10)+"/checkpoint",
		client.Limits.MaxCheckpointBytes, "text/plain; charset=utf-8")
	if err != nil {
		return nil, err
	}
	return fetchGenerationSubtree(ctx, reader, client.State, view, snapshot, note, index, client.Limits, observe(view))
}

func generationResourceReader(rpc *Client, log uint16, limits GenerationDistributionLimits) DistributionClient {
	return DistributionClient{
		RPC: rpc, LogNumber: log,
		MaxCheckpointBytes: limits.MaxCheckpointBytes, MaxLandmarkBytes: limits.MaxLandmarkBytes,
		MaxActiveLandmarks: limits.MaxActiveLandmarks, MaxTileRequests: limits.MaxTileRequests,
		MaxPolicyBytes: limits.MaxPolicyBytes, MaxEntryBundleBytes: limits.MaxEntryBundleBytes,
		MaxCheckpointAge: limits.MaxCheckpointAge, MaxFutureSkew: limits.MaxFutureSkew,
	}
}

// Capture the receipt time once, at the boundary where the complete
// response set is available. It is never the clock for acceptance.
type observeDistribution func(*truststate.GenerationVerifier) truststate.DistributionObservation

func fetchGenerationSubtree(ctx context.Context, reader DistributionClient, state *truststate.GenerationStore,
	view *truststate.GenerationVerifier, snapshot truststate.GenerationSnapshot, note []byte, index uint64, limits GenerationDistributionLimits, seen truststate.DistributionObservation,
) (*truststate.GenerationLiveSubtree, error) {
	evidence, err := readCheckpointVotesAt(ctx, reader, view, note, limits, seen.ObservedAt())
	if err != nil {
		return nil, err
	}
	channel := "c2sp-private"
	if reader.MirrorRPC != nil {
		channel = "c2sp-public"
	}
	if snapshot.Document.Continuity != nil {
		if err := seen.Check(ctx, channel, evidence, nil, limits.MaxCheckpointAge, limits.MaxFutureSkew); err != nil {
			return nil, err
		}
	}
	instance, head := view.CapturedHead()
	if head.Size > evidence.Size {
		return nil, truststate.ErrOlderCheckpoint
	}
	landmark, err := readGenerationLandmark(ctx, reader, evidence.Size, index, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	root := tlog.Hash(evidence.Root)
	tiles := &verifiedTileReader{client: reader, ctx: ctx, remaining: limits.MaxTileRequests, cache: make(map[tlog.Tile][]byte)}
	source := tlog.TileHashReader(tlog.Tree{N: int64(evidence.Size), Hash: root}, tiles)
	left, right, err := merkle.Cover(landmark.PreviousSize, landmark.Size)
	if err != nil {
		return nil, err
	}
	intervals := []merkle.Interval{left}
	if right.Start != right.End {
		intervals = append(intervals, right)
	}
	for _, interval := range intervals {
		hash, err := remoteHashRange(source, interval.Start, interval.End)
		if err != nil {
			return nil, err
		}
		path, err := remoteConsistencyPath(source, 0, evidence.Size, interval.Start, interval.End, true)
		if err != nil {
			return nil, err
		}
		landmark.Subtrees = append(landmark.Subtrees, certificate.GenericTrustedSubtree{Start: interval.Start, End: interval.End, Hash: hash[:]})
		evidence.Subtrees = append(evidence.Subtrees, truststate.GenerationSubtreeEvidence{
			Landmark: landmark.Number, Start: interval.Start, End: interval.End, Consistency: path,
		})
	}

	if head.Size > 0 && head.Size < evidence.Size {
		evidence.PreviousConsistency, err = remoteConsistencyPath(source, 0, evidence.Size, 0, head.Size, true)
		if err != nil {
			return nil, err
		}
	}
	if reader.MirrorRPC != nil {
		if err := verifyPublicEntryBundle(ctx, reader, source, evidence.Size, index); err != nil {
			return nil, err
		}
	}
	encoded, err := json.Marshal(truststate.GenerationLiveEvidenceV1{
		FormatVersion: 1, Instance: instance, Source: channel, PolicyVersion: snapshot.Version, Digest: snapshot.Digest,
		Landmark: landmark, Log: evidence,
	})
	if err != nil || len(encoded) > limits.MaxPolicyBytes {
		return nil, errInput
	}
	return view.AcquireSubtreeAtHead(ctx, encoded, head, limits.MaxCheckpointAge, limits.MaxFutureSkew, time.Now().UTC())
}

// Generation-bound acceptance uses a half-open time window, including
// the skew boundary and excluding the instant the vote expires.
func freshGenerationVote(timestamp uint64, now time.Time, age, skew time.Duration) bool {
	return freshSignature(timestamp, now, age, skew) && time.Unix(int64(timestamp), 0).After(now.Add(-age))
}

func readCheckpointVotesAt(ctx context.Context, reader DistributionClient, view *truststate.GenerationVerifier, note []byte, limits GenerationDistributionLimits, now time.Time) (truststate.GenerationLogEvidence, error) {
	policy, err := view.CurrentPolicy(ctx, now)
	if err != nil {
		return truststate.GenerationLogEvidence{}, err
	}
	origin, err := certificate.LogOrigin(policy.Certificate.CAID, reader.LogNumber)
	if err != nil {
		return truststate.GenerationLogEvidence{}, err
	}
	if len(note) == 0 || len(note) > policy.Certificate.Limits.MaxProofBytes {
		return truststate.GenerationLogEvidence{}, fmt.Errorf("%w: invalid checkpoint size", ErrRemote)
	}
	// GenericTrust requires the issuer's exact ID and public key. Include it
	// in the same pass as all other approved signers, exactly once.
	type vote struct {
		index int
		name  string
	}
	var present []vote
	for i, signer := range policy.Cosigners {
		if err := ctx.Err(); err != nil {
			return truststate.GenerationLogEvidence{}, err
		}
		name, err := certificate.Name(signer.ID)
		if err != nil {
			return truststate.GenerationLogEvidence{}, err
		}
		inNote, err := cosign.CheckpointSignerPresent(note, name)
		if err != nil {
			return truststate.GenerationLogEvidence{}, fmt.Errorf("%w: malformed checkpoint signature block", ErrRemote)
		}
		if !inNote && signer.Required {
			return truststate.GenerationLogEvidence{}, fmt.Errorf("%w: missing required checkpoint signer", ErrRemote)
		}
		if inNote {
			present = append(present, vote{i, name})
		}
	}
	// The encoded proof repeats the note for every present approved ID.
	// Account for all of them, including optional witnesses, before verifying
	// signatures or requesting any other resource. Never trim to quorum.
	if len(present) == 0 || len(present) < policy.MinimumValid {
		return truststate.GenerationLogEvidence{}, fmt.Errorf("%w: insufficient checkpoint quorum", ErrRemote)
	}
	if len(note) > limits.MaxPolicyBytes/(2*len(present)) {
		return truststate.GenerationLogEvidence{}, fmt.Errorf("%w: checkpoint evidence exceeds budget", ErrRemote)
	}
	evidence := truststate.GenerationLogEvidence{Number: reader.LogNumber}
	valid := 0
	for _, v := range present {
		if err := ctx.Err(); err != nil {
			return truststate.GenerationLogEvidence{}, err
		}
		signer := policy.Cosigners[v.index]
		signed, signature, err := cosign.ParseCheckpointNote(note, origin, v.name, signer.Public)
		if err != nil && (signer.Required || !errors.Is(err, cosign.ErrRejectedVote)) {
			return truststate.GenerationLogEvidence{}, fmt.Errorf("%w: invalid checkpoint signature", ErrRemote)
		}
		if err == nil && freshGenerationVote(signature.Timestamp, now, limits.MaxCheckpointAge, limits.MaxFutureSkew) {
			valid++
			evidence.Size, evidence.Root = signed.Size, signed.Root
		} else if signer.Required {
			return truststate.GenerationLogEvidence{}, fmt.Errorf("%w: checkpoint signature outside freshness window", ErrRemote)
		}
		// Retain every binding. The durable verifier independently
		// validates the same complete note and discounts non-votes.
		evidence.Cosigners = append(evidence.Cosigners, truststate.GenerationCheckpointEvidence{ID: signer.ID, Note: note})
	}
	if valid < policy.MinimumValid {
		return truststate.GenerationLogEvidence{}, fmt.Errorf("%w: insufficient valid checkpoint votes", ErrRemote)
	}
	return evidence, ctx.Err()
}

func readGenerationLandmark(ctx context.Context, reader DistributionClient, checkpointSize, index uint64, now time.Time) (certificate.GenericLandmark, error) {
	wire, err := reader.read(ctx, "/"+strconv.FormatUint(uint64(reader.LogNumber), 10)+"/landmarks",
		reader.MaxLandmarkBytes, "text/plain; charset=utf-8")
	if err != nil {
		return certificate.GenericLandmark{}, err
	}
	_, active, err := ledger.ParseActiveLandmarks(wire, now, int(reader.MaxLandmarkBytes), reader.MaxActiveLandmarks)
	if err != nil {
		return certificate.GenericLandmark{}, err
	}
	for i := len(active) - 2; i >= 0; i-- {
		if active[i].Size <= index {
			continue
		}
		if !active[i].ActiveAt(now) || index < active[i+1].Size || active[i].Size > checkpointSize {
			return certificate.GenericLandmark{}, ErrRemote
		}
		return certificate.GenericLandmark{Number: active[i].Number, PreviousSize: active[i+1].Size,
			Size: active[i].Size, ExpiresAt: active[i].Expires}, nil
	}
	return certificate.GenericLandmark{}, ErrRemote
}
