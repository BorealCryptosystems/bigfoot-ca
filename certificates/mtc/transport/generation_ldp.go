// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// GenerationLDPResult separates the live validated roots and leaf from
// untrusted distribution numbering/expiry. Distribution cannot authorize
// persistent trust or Trust Anchor ID announcements.
type GenerationLDPResult struct {
	Subtrees     *truststate.GenerationLiveSubtree
	Certificate  *x509.Certificate
	Distribution ldp.LandmarkObservation
}

// GenerationLDPClient uses only the active generation's explicit v3 policy.
// It keeps one captured generation/head across approved endpoints under one
// deadline. No legacy trust state, protocol fallback or signing is used.
type GenerationLDPClient struct {
	State          *truststate.GenerationStore
	LogNumber      uint16
	MaxPolicyBytes int
	// OlderProof optionally supplies a local, public partition ending at the
	// captured head. It is never sent to a distributor or used for promotion.
	OlderProof *merkle.Partition
}

func (client GenerationLDPClient) Retrieve(ctx context.Context, der, crlDER []byte) (GenerationLDPResult, error) {
	if ctx == nil || client.State == nil || client.LogNumber == 0 || client.MaxPolicyBytes <= 0 || client.MaxPolicyBytes > 4<<20 {
		return GenerationLDPResult{}, errInput
	}
	if err := ctx.Err(); err != nil {
		return GenerationLDPResult{}, err
	}
	now := time.Now().UTC()
	selected, err := client.State.ReadGeneration(ctx, now)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	if !selected.Document.AllowsSource("ldp-amendment-v3") || selected.Document.LDP == nil {
		return GenerationLDPResult{}, errInput
	}
	// Charge even the policy read to the single acquisition deadline.
	ctx, cancel := context.WithDeadline(ctx, now.Add(time.Duration(selected.Document.LDP.TimeoutSeconds)*time.Second))
	defer cancel()
	if err := ctx.Err(); err != nil {
		return GenerationLDPResult{}, err
	}
	if selected.Document.Revocation == "crl" {
		if _, err := client.State.RefreshGenerationCRL(ctx, selected.Version, selected.Digest, crlDER, now); err != nil {
			return GenerationLDPResult{}, err
		}
	}
	view, err := client.State.OpenVerifier(ctx, client.LogNumber, crlDER, now)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	snapshot, err := view.Snapshot(ctx, now)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	if snapshot.Version != selected.Version || snapshot.Digest != selected.Digest {
		return GenerationLDPResult{}, truststate.ErrGenerationChanged
	}
	policy, err := view.CurrentPolicy(ctx, now)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	source, err := certificate.ParseGenericSource(der, policy)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	instance, expected := view.CapturedHead()
	retrieval := *snapshot.Document.LDP
	endpoints, err := ldp.ParseExtension(source.Leaf, retrieval.ExperimentalOID, 8, policy.Certificate.Limits.MaxExtensionBytes)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	rpc, err := ldp.NewClient(retrieval)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	defer rpc.Close()

	freshness := ldp.Freshness{MaxAge: time.Duration(retrieval.MaxCheckpointAgeSeconds) * time.Second,
		MaxFutureSkew: time.Duration(retrieval.MaxFutureSkewSeconds) * time.Second}
	var failures error
	seen := map[uint64]*truststate.LDPObservation{}
	var archive archiveSelection

	for _, endpoint := range endpoints {
		// ParseExtension already rejects repeated endpoints.
		if !slices.Contains(retrieval.AllowedBaseURIs, endpoint) {
			continue
		}
		attemptTime := time.Now().UTC()
		if err := checkAcquisitionTime(source.Leaf, attemptTime); err != nil {
			return GenerationLDPResult{}, err
		}
		if err := ctx.Err(); err != nil {
			return GenerationLDPResult{}, errors.Join(failures, err)
		}
		if err := view.Current(ctx, attemptTime); err != nil {
			return GenerationLDPResult{}, err
		}
		response, err := rpc.FetchV3(ctx, endpoint, ldp.RequestV3{Subtree: source.Interval})
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		// Authenticate the quorum independently of any companion or proof.
		// A broken proof must not erase an authenticated fork observation.
		observation, err := view.ObserveLDPTarget(ctx, response.Checkpoint, seen[response.Checkpoint.Size])
		if err != nil {
			if errors.Is(err, ldp.ErrEncoding) {
				failures = errors.Join(failures, err)
				continue
			}
			return GenerationLDPResult{}, err
		}
		seen[response.Checkpoint.Size] = observation
		observed, err := ldp.AuthenticateResponseV3(response, source, policy, nil, time.Now().UTC(), freshness,
			retrieval.MaxLandmarkBytes, retrieval.MaxActiveLandmarks)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		partition, err := continuityPartition(ctx, rpc, endpoint, response, expected, &archive)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		if response.Checkpoint.Size < expected.Size {
			if client.OlderProof == nil || !selected.Document.Continuity.AllowOlderCertificate {
				failures = errors.Join(failures, truststate.ErrOlderCheckpoint)
				continue
			}
			partition = client.OlderProof
		}
		evidence, err := generationLDPEvidence(response, partition, observed, policy, instance, snapshot.Version, snapshot.Digest, client.MaxPolicyBytes)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		if response.Checkpoint.Size < expected.Size {
			leaf, err := view.VerifyOlderRelative(ctx, evidence, der)
			if err != nil {
				if retryEndpoint(err) {
					failures = errors.Join(failures, err)
					continue
				}
				return GenerationLDPResult{}, err
			}
			return GenerationLDPResult{Certificate: leaf, Distribution: observed}, nil
		}
		live, err := view.AcquireSubtreeAtHead(ctx, evidence, expected, freshness.MaxAge, freshness.MaxFutureSkew, time.Now().UTC())
		if err != nil {
			if retryEndpoint(err) {
				failures = errors.Join(failures, err)
				continue
			}
			return GenerationLDPResult{}, err
		}
		leaf, err := live.VerifyRelative(ctx, der, time.Now().UTC())
		if err != nil {
			return GenerationLDPResult{}, err
		}
		return GenerationLDPResult{Subtrees: live, Certificate: leaf, Distribution: observed}, nil
	}
	return GenerationLDPResult{}, errors.Join(ldp.ErrRetrieval, failures, ctx.Err())
}

func checkAcquisitionTime(leaf *x509.Certificate, now time.Time) error {
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("certificate not yet valid: %w", truststate.ErrValidationExpired)
	}
	if !now.Before(leaf.NotAfter) {
		return truststate.ErrValidationExpired
	}
	return nil
}

// Only discard remote evidence. A local refusal, conflict, uncertain
// commitment or policy change ends the whole operation.
func retryEndpoint(err error) bool {
	if errors.Is(err, truststate.ErrDivergence) || errors.Is(err, truststate.ErrGenerationIncomplete) || errors.Is(err, truststate.ErrGenerationObservationFailed) || errors.Is(err, truststate.ErrHeadAdvanced) {
		return false
	}
	return errors.Is(err, truststate.ErrContinuityProof) || errors.Is(err, truststate.ErrOlderCheckpoint) || errors.Is(err, ldp.ErrEncoding) || errors.Is(err, truststate.ErrRetention)
}

// Carries original public signatures in the existing SDK evidence format.
// It never signs. The generation verifier independently checks the complete
// quorum, both roots and captured predecessor again before durable engagement.
func generationLDPEvidence(response ldp.ResponseV3, partition *merkle.Partition, observed ldp.LandmarkObservation,
	policy certificate.GenericTrust, instance [32]byte, version uint64, digest [32]byte, limit int,
) ([]byte, error) {
	evidence := truststate.GenerationLogEvidence{Number: policy.Certificate.LogNumber,
		Size: response.Checkpoint.Size, Root: response.Checkpoint.Root, LDP: &response.Checkpoint, Partition: partition}
	landmark := certificate.GenericLandmark{Number: observed.Number, PreviousSize: observed.PreviousSize,
		Size: observed.Size, ExpiresAt: observed.DeclaredExpiry.Unix()}
	proofs := []ldp.SubtreeProof{response.Certificate}
	if response.Companion != nil {
		if response.Companion.Source.Start < proofs[0].Source.Start {
			proofs = []ldp.SubtreeProof{*response.Companion, response.Certificate}
		} else {
			proofs = append(proofs, *response.Companion)
		}
	}
	for _, proof := range proofs {
		root := proof.SourceRoot
		landmark.Subtrees = append(landmark.Subtrees, certificate.GenericTrustedSubtree{Start: proof.Source.Start, End: proof.Source.End, Hash: bytes.Clone(root[:])})
		evidence.Subtrees = append(evidence.Subtrees, truststate.GenerationSubtreeEvidence{Landmark: landmark.Number,
			Start: proof.Source.Start, End: proof.Source.End, Consistency: proof.Consistency})
	}
	encoded, err := json.Marshal(truststate.GenerationLiveEvidenceV1{FormatVersion: 1, Source: "ldp-amendment-v3", Instance: instance,
		PolicyVersion: version, Digest: digest, Landmark: landmark, Log: evidence})
	if err != nil || len(encoded) > limit {
		return nil, errors.Join(ldp.ErrLimit, err)
	}
	return encoded, nil
}

// Never let different distributors progressively refine a cohort within
// a retrieval, even after one of them fails to serve the selected proof.
type archiveSelection struct {
	set     bool
	mask    [64]byte
	status  uint8
	compact bool
}

// The reader alone selects the archive cohort. A malformed object never
// authorizes a more precise query or a change of target.
func continuityPartition(ctx context.Context, rpc *ldp.Client, base string, r ldp.ResponseV3, h truststate.GenerationHead, archive *archiveSelection) (*merkle.Partition, error) {
	c := r.Checkpoint
	if h.Size == 0 || h.Size >= c.Size {
		return nil, nil
	}
	verify := func(p merkle.Partition) error { return p.Verify(h.Size, h.Root, c.Size, c.Root) }
	if err := verify(r.Window); err == nil {
		return &r.Window, nil
	} else if !errors.Is(err, merkle.ErrRange) {
		return nil, ldp.ErrContinuityInvalid
	}
	req := ldp.ObjectRequest{Snapshot: r.Snapshot, Kind: "window"}
	long, err := rpc.FetchObjectV3(ctx, base, req)
	if err != nil {
		return nil, err
	}
	p := long.Partition
	if p.VerifyTarget(c.Size, c.Root) != nil {
		return nil, ldp.ErrContinuityInvalid
	}
	short, err := merkle.WindowCuts(p.Cuts[1:], 4)
	if err != nil || !slices.Equal(short, r.Window.Cuts) {
		return nil, ldp.ErrContinuityInvalid
	}
	if err := verify(p); err == nil {
		return &p, nil
	} else if !errors.Is(err, merkle.ErrRange) {
		return nil, ldp.ErrContinuityInvalid
	}
	req.Block = h.Size / 512
	req.Kind = "descriptor"
	desc, err := rpc.FetchObjectV3(ctx, base, req)
	if err != nil {
		return nil, err
	}
	compact, err := merkle.UseCompact(h.Size, c.Size, 0, desc.Mask)
	if err != nil {
		return nil, ldp.ErrContinuityInvalid
	}
	selection := archiveSelection{true, desc.Mask, desc.Status, compact}
	if archive.set && *archive != selection {
		return nil, ldp.ErrContinuityInvalid
	}
	*archive = selection
	req.Kind = "universal"
	if compact {
		req.Kind = "compact"
	}
	block, err := rpc.FetchObjectV3(ctx, base, req)
	if err != nil {
		return nil, err
	}
	if desc.Status != block.Status || desc.Mask != block.Mask || block.Partition.VerifyArchive(h.Size, h.Root, c.Size, c.Root, 0, desc.Mask, compact) != nil {
		return nil, ldp.ErrContinuityInvalid
	}
	return &block.Partition, nil
}
