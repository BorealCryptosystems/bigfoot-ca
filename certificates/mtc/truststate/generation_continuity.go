// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// GenerationTreeSource is an existing immutable Merkle reader, such as a
// nosql journal. The owner supplies bounded storage I/O and keeps it open.
// The builder checks cancellation between calls; it cannot interrupt a reader
// that does not accept contexts. It opens no store and makes no network call.
type GenerationTreeSource interface {
	RootAt(size uint64) (merkle.Hash, error)
	SubtreeConsistencyProof(start, end, size uint64) ([]merkle.Hash, error)
}

// DecodeGenerationReferences decodes a bounded canonical evidence envelope
// bound to the exact candidate. It authenticates no checkpoint or subtree.
// BuildGenerationContinuity replaces its paths using the actual journal and
// checks the cosignatures and resulting proofs before returning evidence.
// An absent envelope is allowed only when the candidate retains no subtrees.
func DecodeGenerationReferences(data, payload []byte, now time.Time, maxBytes int) ([]GenerationLogEvidence, error) {
	document, err := DecodeTrustGenerationV1(payload, now, maxBytes)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		if document.Resolution != nil {
			return nil, ErrContinuityProof
		}
		for _, log := range document.Logs {
			if len(log.Retained) != 0 {
				return nil, ErrState
			}
		}
		return nil, nil
	}
	var evidence GenerationEvidenceV1
	if err := decodeCanonicalGenerationJSON(data, maxBytes, &evidence); err != nil {
		return nil, err
	}
	identity, err := document.Instance.Identity()
	if err != nil || evidence.FormatVersion != 1 || evidence.Instance != identity ||
		evidence.PolicyVersion != document.PolicyVersion || evidence.Digest != sha256.Sum256(payload) ||
		len(evidence.Logs) > maxGenerationActiveLandmarks {
		return nil, ErrState
	}
	return evidence.Logs, nil
}

// BuildGenerationContinuity builds public paths for one destination and exact
// candidate. references supplies one reference and signed checkpoint notes
// per retained log, in document order. For recovery the signed target R
// precedes those items. Caller-supplied paths are replaced by
// paths read from sources and then verified. No signing or append occurs.
// Empty replacement returns no evidence. This result grants no approval;
// preparation rechecks the actual destination state and all required evidence.
func BuildGenerationContinuity(ctx context.Context, destination GenerationHeadsV1,
	payload []byte, references []GenerationLogEvidence, sources map[uint16]GenerationTreeSource,
	now time.Time, maxBytes int,
) ([]byte, error) {
	if ctx == nil || now.IsZero() || destination.validate() != nil ||
		len(references) > maxGenerationActiveLandmarks || len(sources) > maxGenerationActiveLandmarks {
		return nil, ErrState
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	document, err := DecodeTrustGenerationV1(payload, now, maxBytes)
	if err != nil {
		return nil, err
	}
	identity, err := document.Instance.Identity()
	if err != nil || identity != destination.Instance || document.PolicyVersion <= destination.PolicyVersion {
		return nil, ErrRollback
	}
	remaining := maxBytes
	for _, reference := range references {
		if len(reference.Cosigners) > document.Limits.MaxCosignatures {
			return nil, ErrLimit
		}
		for _, item := range reference.Cosigners {
			if len(item.Note) > remaining {
				return nil, ErrLimit
			}
			remaining -= len(item.Note)
		}
	}
	result := GenerationEvidenceV1{FormatVersion: 1, Instance: identity,
		PolicyVersion: document.PolicyVersion, Digest: sha256.Sum256(payload)}
	index := 0
	logs := document.Logs
	if r := document.Resolution; r != nil {
		logs = append([]GenerationLog{{Number: r.Resume.Log}}, logs...)
	}
	for i, log := range logs {
		recovering := i == 0 && document.Resolution != nil
		if !recovering && len(log.Retained) == 0 {
			continue
		}
		if index >= len(references) || references[index].Number != log.Number {
			return nil, ErrState
		}
		source := sources[log.Number]
		if source == nil || reflect.ValueOf(source).Kind() == reflect.Pointer && reflect.ValueOf(source).IsNil() {
			return nil, ErrState
		}
		var previous *generationHead
		for _, head := range destination.Heads {
			if head.Log == log.Number {
				previous = &generationHead{Log: head.Log, Size: head.Size, Root: head.Root}
				break
			}
		}
		if recovering && (previous == nil || references[index].Size != document.Resolution.Resume.Size || references[index].Root != document.Resolution.Resume.Root) {
			return nil, ErrState
		}
		evidence, err := buildGenerationLogEvidence(ctx, document, log, references[index], source, previous, now)
		if err != nil {
			return nil, err
		}
		if recovering {
			if err := buildRecoveryPath(ctx, document, source, *previous, &evidence, now); err != nil {
				return nil, err
			}
		}
		result.Logs = append(result.Logs, evidence)
		index++
	}
	if index != len(references) {
		return nil, ErrState
	}
	if index == 0 {
		return nil, nil
	}
	data, err := json.Marshal(result)
	if err != nil || len(data) > maxBytes {
		return nil, ErrLimit
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

func buildGenerationLogEvidence(ctx context.Context, document TrustGenerationV1, log GenerationLog,
	reference GenerationLogEvidence, source GenerationTreeSource, previous *generationHead, now time.Time,
) (GenerationLogEvidence, error) {
	if len(reference.Cosigners) == 0 || len(reference.Cosigners) > document.Limits.MaxCosignatures ||
		reference.Size == 0 || reference.Size > merkle.MaxTreeSize {
		return GenerationLogEvidence{}, ErrState
	}
	if err := ctx.Err(); err != nil {
		return GenerationLogEvidence{}, err
	}
	root, err := source.RootAt(reference.Size)
	if err != nil || root != reference.Root {
		return GenerationLogEvidence{}, errors.Join(ErrState, err)
	}
	result := GenerationLogEvidence{Number: log.Number, Size: reference.Size, Root: root}
	policy, err := document.policyForLog(log.Number, now)
	if err != nil {
		return GenerationLogEvidence{}, err
	}
	origin, err := certificate.LogOrigin(document.Instance.CAID, log.Number)
	if err != nil {
		return GenerationLogEvidence{}, err
	}
	proof := func(start, end, size uint64) ([]merkle.Hash, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path, err := source.SubtreeConsistencyProof(start, end, size)
		if err != nil {
			return nil, err
		}
		if len(path) > maxGenerationProofHashes {
			return nil, ErrLimit
		}
		return append([]merkle.Hash(nil), path...), ctx.Err()
	}
	for _, item := range reference.Cosigners {
		if len(item.Note) == 0 || len(item.Note) > document.Limits.MaxProofBytes {
			return GenerationLogEvidence{}, ErrLimit
		}
		for _, signer := range policy.Cosigners {
			if !bytes.Equal(item.ID, signer.ID) {
				continue
			}
			name, err := certificate.Name(signer.ID)
			if err != nil {
				return GenerationLogEvidence{}, err
			}
			signed, _, err := cosign.ParseCheckpointNote(item.Note, origin, name, signer.Public)
			if document.Continuity != nil && !signer.Required && errors.Is(err, cosign.ErrRejectedVote) {
				result.Cosigners = append(result.Cosigners, GenerationCheckpointEvidence{ID: bytes.Clone(item.ID), Note: bytes.Clone(item.Note)})
				break
			}
			if err != nil {
				return GenerationLogEvidence{}, err
			}
			path, err := proof(0, reference.Size, signed.Size)
			if err != nil {
				return GenerationLogEvidence{}, err
			}
			result.Cosigners = append(result.Cosigners, GenerationCheckpointEvidence{
				ID: bytes.Clone(item.ID), Note: bytes.Clone(item.Note), Consistency: path,
			})
			break
		}
	}
	if previous != nil && previous.Size > 0 {
		result.PreviousConsistency, err = proof(0, previous.Size, reference.Size)
		if err != nil {
			return GenerationLogEvidence{}, err
		}
	}
	delegated := document.Validation.Mode == "delegated"
	if !delegated {
		for _, landmark := range log.Retained {
			for _, subtree := range landmark.Subtrees {
				path, err := proof(subtree.Start, subtree.End, reference.Size)
				if err != nil {
					return GenerationLogEvidence{}, err
				}
				result.Subtrees = append(result.Subtrees, GenerationSubtreeEvidence{
					Landmark: landmark.Number, Start: subtree.Start, End: subtree.End, Consistency: path,
				})
			}
		}
	}
	if _, err := verifyGenerationLogEvidence(ctx, document, log, result, previous, now, delegated); err != nil {
		return GenerationLogEvidence{}, err
	}
	return result, nil
}
