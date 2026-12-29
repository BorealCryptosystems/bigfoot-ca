// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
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

// GenerationLDPClient uses only the active generation's explicit v2 policy.
// It keeps one captured generation/head across approved endpoints under one
// deadline. No legacy trust state, protocol fallback or signing is used.
type GenerationLDPClient struct {
	State          *truststate.GenerationStore
	LogNumber      uint16
	MaxPolicyBytes int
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
	if selected.Document.Distribution != "ldp-amendment-v2" || selected.Document.LDP == nil {
		return GenerationLDPResult{}, errInput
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
	heads, err := client.State.ExportGenerationHeads(ctx)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	if heads.PolicyVersion != selected.Version || heads.Digest != selected.Digest {
		return GenerationLDPResult{}, truststate.ErrGenerationChanged
	}
	expected := truststate.GenerationHead{Log: client.LogNumber, Root: merkle.EmptyHash()}
	var local *ldp.LocalHead
	for _, head := range heads.Heads {
		if head.Log == client.LogNumber {
			expected = head
			if head.Size != 0 {
				local = &ldp.LocalHead{Size: head.Size, Root: head.Root}
			}
			break
		}
	}
	retrieval := *snapshot.Document.LDP
	endpoints, err := ldp.ParseExtension(source.Leaf, retrieval.ExperimentalOID, retrieval.MaxURIBytes, retrieval.MaxURIBytes)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	rpc, err := ldp.NewClient(retrieval)
	if err != nil {
		return GenerationLDPResult{}, err
	}
	defer rpc.Close()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(retrieval.TimeoutSeconds)*time.Second)
	defer cancel()
	freshness := ldp.Freshness{MaxAge: time.Duration(retrieval.MaxCheckpointAgeSeconds) * time.Second,
		MaxFutureSkew: time.Duration(retrieval.MaxFutureSkewSeconds) * time.Second}
	var failures error
	for _, endpoint := range endpoints {
		if now := time.Now(); now.Before(source.Leaf.NotBefore) || !now.Before(source.Leaf.NotAfter) {
			return GenerationLDPResult{}, truststate.ErrValidationExpired
		}
		if err := ctx.Err(); err != nil {
			return GenerationLDPResult{}, errors.Join(failures, err)
		}
		if err := view.Current(ctx, time.Now()); err != nil {
			return GenerationLDPResult{}, err
		}
		response, err := rpc.FetchV2(ctx, endpoint, ldp.RequestV2{Subtree: source.Interval, HeadSize: expected.Size})
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		observed, err := ldp.AuthenticateResponseV2(response, source, policy, local, time.Now().UTC(), freshness,
			retrieval.MaxLandmarkBytes, retrieval.MaxActiveLandmarks)
		if err != nil {
			if errors.Is(err, ldp.ErrCheckpointDivergence) || errors.Is(err, ldp.ErrContinuityInvalid) {
				return GenerationLDPResult{}, err
			}
			failures = errors.Join(failures, err)
			continue
		}
		evidence, err := generationLDPEvidence(response, observed, policy, heads.Instance, snapshot.Version, snapshot.Digest, client.MaxPolicyBytes)
		if err != nil {
			return GenerationLDPResult{}, err
		}
		live, err := view.AcquireSubtreeAtHead(ctx, evidence, expected, freshness.MaxAge, freshness.MaxFutureSkew, time.Now().UTC())
		if err != nil {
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

// Re-encodes existing public signatures in the existing SDK evidence format.
// It never signs. The generation verifier independently checks the complete
// quorum, both roots and captured predecessor again before durable engagement.
func generationLDPEvidence(response ldp.ResponseV2, observed ldp.LandmarkObservation,
	policy certificate.GenericTrust, instance [32]byte, version uint64, digest [32]byte, limit int,
) ([]byte, error) {
	origin, err := certificate.LogOrigin(policy.Certificate.CAID, policy.Certificate.LogNumber)
	if err != nil {
		return nil, err
	}
	text, err := cosign.NoteText(origin, response.Checkpoint.Size, response.Checkpoint.Root)
	if err != nil {
		return nil, err
	}
	evidence := truststate.GenerationLogEvidence{Number: policy.Certificate.LogNumber,
		Size: response.Checkpoint.Size, Root: response.Checkpoint.Root}
	used := 0
	for _, signature := range response.Checkpoint.Signatures {
		for _, signer := range policy.Cosigners {
			if !bytes.Equal(signer.ID, signature.ID) {
				continue
			}
			name, err := certificate.Name(signer.ID)
			if err != nil {
				return nil, err
			}
			line, err := cosign.NoteLine(name, signer.Public.Bytes(), signature.Timestamp, signature.Signature)
			if err != nil {
				return nil, err
			}
			size := len(text) + 1 + len(line)
			if size > policy.Certificate.Limits.MaxProofBytes || size > limit/2-used {
				return nil, errInput
			}
			used += size
			note := append(append(append([]byte(nil), text...), '\n'), line...)
			evidence.Cosigners = append(evidence.Cosigners, truststate.GenerationCheckpointEvidence{ID: bytes.Clone(signer.ID), Note: note})
			break
		}
	}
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
	if response.Head != nil {
		evidence.PreviousConsistency = response.Head.Hashes
	}
	encoded, err := json.Marshal(truststate.GenerationLiveEvidenceV1{FormatVersion: 1, Instance: instance,
		PolicyVersion: version, Digest: digest, Landmark: landmark, Log: evidence})
	if err != nil || len(encoded) > limit {
		return nil, errors.Join(errInput, err)
	}
	return encoded, nil
}
