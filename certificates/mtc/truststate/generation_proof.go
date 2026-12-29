// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const maxGenerationProofHashes = 96

// GenerationCheckpointEvidence binds a policy cosigner to a signed reference
// checkpoint, or a larger checkpoint containing the reference. Consistency
// proves inclusion of the reference prefix in that cosigner's larger tree.
// Note is an existing C2SP checkpoint note, never a key supplied by the proof.
type GenerationCheckpointEvidence struct {
	ID          []byte
	Note        []byte
	Consistency []merkle.Hash `json:",omitempty"`
}

// GenerationSubtreeEvidence authenticates one exact retained interval against
// the reference checkpoint. Entries follow the document's landmark/root order.
type GenerationSubtreeEvidence struct {
	Landmark    uint64
	Start       uint64
	End         uint64
	Consistency []merkle.Hash `json:",omitempty"`
}

// GenerationLogEvidence is public preparation input, not durable provenance.
// PreviousConsistency links the destination's retained head to the reference;
// cosigner signatures and subtree paths are checked anew for each transition.
type GenerationLogEvidence struct {
	Number              uint16
	Size                uint64
	Root                merkle.Hash
	Cosigners           []GenerationCheckpointEvidence
	Subtrees            []GenerationSubtreeEvidence `json:",omitempty"`
	PreviousConsistency []merkle.Hash               `json:",omitempty"`
}

func verifyGenerationLogEvidence(ctx context.Context, document TrustGenerationV1, log GenerationLog,
	evidence GenerationLogEvidence, previous *generationHead, now time.Time, delegated bool,
) (generationHead, error) {
	return verifyGenerationLogEvidenceAt(ctx, document, log, evidence, previous, now, delegated, nil)
}

func verifyGenerationLogEvidenceAt(ctx context.Context, document TrustGenerationV1, log GenerationLog,
	evidence GenerationLogEvidence, previous *generationHead, now time.Time, delegated bool, freshness *generationCheckpointFreshness,
) (generationHead, error) {
	if ctx == nil || now.IsZero() || ctx.Err() != nil {
		if ctx != nil && ctx.Err() != nil {
			return generationHead{}, ctx.Err()
		}
		return generationHead{}, ErrState
	}
	if evidence.Number != log.Number || len(log.Retained) == 0 || evidence.Size == 0 ||
		evidence.Size > merkle.MaxTreeSize || evidence.Size < log.Retained[len(log.Retained)-1].Size ||
		len(evidence.Cosigners) == 0 || len(evidence.Cosigners) > document.Limits.MaxCosignatures ||
		len(evidence.PreviousConsistency) > maxGenerationProofHashes {
		return generationHead{}, ErrState
	}
	policy, err := document.policyForLog(log.Number, now)
	if err != nil || policy.ValidateStructure() != nil {
		return generationHead{}, ErrState
	}
	origin, err := certificate.LogOrigin(document.Instance.CAID, log.Number)
	if err != nil {
		return generationHead{}, err
	}
	verified := make(map[string]bool, len(evidence.Cosigners))
	for _, item := range evidence.Cosigners {
		if err := ctx.Err(); err != nil {
			return generationHead{}, err
		}
		if len(item.Note) == 0 || len(item.Note) > document.Limits.MaxProofBytes ||
			len(item.Consistency) > maxGenerationProofHashes {
			return generationHead{}, ErrLimit
		}
		var approved *certificate.PolicyCosigner
		for i := range policy.Cosigners {
			if bytes.Equal(item.ID, policy.Cosigners[i].ID) {
				approved = &policy.Cosigners[i]
				break
			}
		}
		if approved == nil {
			continue
		}
		if verified[string(item.ID)] {
			return generationHead{}, ErrState
		}
		name, err := certificate.Name(approved.ID)
		if err != nil {
			return generationHead{}, err
		}
		checkpoint, signature, err := cosign.ParseCheckpointNote(item.Note, origin, name, approved.Public)
		if err != nil || checkpoint.Size < evidence.Size ||
			!merkle.VerifyConsistency(checkpoint.Size, 0, evidence.Size, item.Consistency, evidence.Root, checkpoint.Root) {
			return generationHead{}, ErrState
		}
		if freshness != nil {
			if err := freshness.include(signature.Timestamp, now); err != nil {
				return generationHead{}, err
			}
		}
		verified[string(item.ID)] = true
	}
	if len(verified) < policy.MinimumValid {
		return generationHead{}, ErrState
	}
	for _, signer := range policy.Cosigners {
		if signer.Required && !verified[string(signer.ID)] {
			return generationHead{}, ErrState
		}
	}
	if previous == nil {
		if len(evidence.PreviousConsistency) != 0 {
			return generationHead{}, ErrState
		}
	} else if previous.Log != log.Number || evidence.Size < previous.Size ||
		!merkle.VerifyConsistency(evidence.Size, 0, previous.Size, evidence.PreviousConsistency, previous.Root, evidence.Root) {
		return generationHead{}, ErrRollback
	}
	if delegated {
		// Only the subtree validation is delegated. The independent local
		// reference/quorum and destination continuity checks above still run.
		if len(evidence.Subtrees) != 0 {
			return generationHead{}, ErrState
		}
	} else if err := verifyGenerationSubtreePaths(log, evidence); err != nil {
		return generationHead{}, err
	}
	return generationHead{Log: log.Number, Size: evidence.Size, Root: evidence.Root}, ctx.Err()
}

func verifyGenerationSubtreePaths(log GenerationLog, evidence GenerationLogEvidence) error {
	index := 0
	for _, landmark := range log.Retained {
		for _, subtree := range landmark.Subtrees {
			if index >= len(evidence.Subtrees) {
				return ErrState
			}
			proof := evidence.Subtrees[index]
			if proof.Landmark != landmark.Number || proof.Start != subtree.Start || proof.End != subtree.End ||
				len(subtree.Hash) != len(merkle.Hash{}) || len(proof.Consistency) > maxGenerationProofHashes {
				return ErrState
			}
			var root merkle.Hash
			copy(root[:], subtree.Hash)
			if !merkle.VerifyConsistency(evidence.Size, subtree.Start, subtree.End, proof.Consistency, root, evidence.Root) {
				return ErrState
			}
			index++
		}
	}
	if index != len(evidence.Subtrees) {
		return ErrState
	}
	return nil
}
