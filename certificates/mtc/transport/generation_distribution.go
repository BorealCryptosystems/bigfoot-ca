// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"context"
	"encoding/json"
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
	if ctx == nil || client.State == nil || client.RPC == nil || client.RPC.public ||
		client.LogNumber == 0 || index >= merkle.MaxTreeSize || client.Limits.validate() != nil {
		return nil, errInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	selected, err := client.State.ReadGeneration(ctx, now)
	if err != nil {
		return nil, err
	}
	if selected.Document.Distribution != "c2sp-private" {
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
	return fetchGenerationSubtree(ctx, reader, client.State, view, snapshot, note, index, client.Limits)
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

func fetchGenerationSubtree(ctx context.Context, reader DistributionClient, state *truststate.GenerationStore,
	view *truststate.GenerationVerifier, snapshot truststate.GenerationSnapshot, note []byte, index uint64, limits GenerationDistributionLimits,
) (*truststate.GenerationLiveSubtree, error) {
	now := time.Now().UTC()
	policy, err := view.CurrentPolicy(ctx, now)
	if err != nil {
		return nil, err
	}
	origin, err := certificate.LogOrigin(policy.Certificate.CAID, reader.LogNumber)
	if err != nil {
		return nil, err
	}
	caName, err := certificate.Name(policy.Certificate.CAID)
	if err != nil {
		return nil, err
	}
	if len(note) == 0 || len(note) > policy.Certificate.Limits.MaxProofBytes || len(note) > limits.MaxPolicyBytes/2 {
		return nil, errInput
	}
	checkpoint, _, err := cosign.ParseCheckpointNote(note, origin, caName, policy.Certificate.CAPublic)
	if err != nil || checkpoint.Size == 0 || checkpoint.Size > merkle.MaxTreeSize {
		return nil, ErrRemote
	}
	evidence := truststate.GenerationLogEvidence{Number: reader.LogNumber, Size: checkpoint.Size, Root: checkpoint.Root}
	// The authenticated note may carry more signatures than a CA/mirror
	// pair. Preserve every policy requirement before fetching Merkle tiles.
	for _, signer := range policy.Cosigners {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name, err := certificate.Name(signer.ID)
		if err != nil {
			return nil, err
		}
		signed, signature, err := cosign.ParseCheckpointNote(note, origin, name, signer.Public)
		if err != nil {
			if signer.Required {
				return nil, ErrRemote
			}
			continue
		}
		if signed != checkpoint || !freshSignature(signature.Timestamp, now, limits.MaxCheckpointAge, limits.MaxFutureSkew) {
			return nil, ErrRemote
		}
		// Bound repeated note encoding before allocation, as the SDK wire
		// evidence binds each signature to its independently approved ID.
		if len(evidence.Cosigners) >= limits.MaxPolicyBytes/(2*len(note)) {
			return nil, errInput
		}
		evidence.Cosigners = append(evidence.Cosigners, truststate.GenerationCheckpointEvidence{ID: signer.ID, Note: note})
	}
	if len(evidence.Cosigners) < policy.MinimumValid {
		return nil, ErrRemote
	}
	landmark, err := readGenerationLandmark(ctx, reader, checkpoint.Size, index, now)
	if err != nil {
		return nil, err
	}
	root := tlog.Hash(checkpoint.Root)
	tiles := &verifiedTileReader{client: reader, ctx: ctx, remaining: limits.MaxTileRequests, cache: make(map[tlog.Tile][]byte)}
	source := tlog.TileHashReader(tlog.Tree{N: int64(checkpoint.Size), Hash: root}, tiles)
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
		path, err := remoteConsistencyPath(source, 0, checkpoint.Size, interval.Start, interval.End, true)
		if err != nil {
			return nil, err
		}
		landmark.Subtrees = append(landmark.Subtrees, certificate.GenericTrustedSubtree{Start: interval.Start, End: interval.End, Hash: hash[:]})
		evidence.Subtrees = append(evidence.Subtrees, truststate.GenerationSubtreeEvidence{
			Landmark: landmark.Number, Start: interval.Start, End: interval.End, Consistency: path,
		})
	}
	heads, err := state.ExportGenerationHeads(ctx)
	if err != nil {
		return nil, err
	}
	if heads.PolicyVersion != snapshot.Version || heads.Digest != snapshot.Digest {
		return nil, truststate.ErrGenerationChanged
	}
	for _, head := range heads.Heads {
		if head.Log != reader.LogNumber {
			continue
		}
		if head.Size > checkpoint.Size {
			return nil, truststate.ErrRollback
		}
		if head.Size < checkpoint.Size {
			evidence.PreviousConsistency, err = remoteConsistencyPath(source, 0, checkpoint.Size, 0, head.Size, true)
			if err != nil {
				return nil, err
			}
		}
	}
	if reader.MirrorRPC != nil {
		if err := verifyPublicEntryBundle(ctx, reader, source, checkpoint.Size, index); err != nil {
			return nil, err
		}
	}
	encoded, err := json.Marshal(truststate.GenerationLiveEvidenceV1{
		FormatVersion: 1, Instance: heads.Instance, PolicyVersion: snapshot.Version, Digest: snapshot.Digest,
		Landmark: landmark, Log: evidence,
	})
	if err != nil || len(encoded) > limits.MaxPolicyBytes {
		return nil, errInput
	}
	return view.AcquireSubtree(ctx, encoded, limits.MaxCheckpointAge, limits.MaxFutureSkew, time.Now().UTC())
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
