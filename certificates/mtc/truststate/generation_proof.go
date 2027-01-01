// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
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
	LDP                 *ldp.Checkpoint             `json:",omitempty"`
	Partition           *merkle.Partition           `json:",omitempty"`
	Subtrees            []GenerationSubtreeEvidence `json:",omitempty"`
	PreviousConsistency []merkle.Hash               `json:",omitempty"`
	Links               []PrefixEvidence            `json:",omitempty"`
	Receipt             *ArchiveReceipt             `json:",omitempty"`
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
	if evidence.Number != log.Number || (len(log.Retained) == 0 && document.Continuity == nil) || evidence.Size == 0 ||
		evidence.Size > merkle.MaxTreeSize ||
		(len(evidence.Cosigners) == 0) != (evidence.LDP != nil) || len(evidence.Cosigners) > document.Limits.MaxCosignatures ||
		len(evidence.PreviousConsistency) > maxGenerationProofHashes {
		return generationHead{}, ErrState
	}
	if err := authenticateGenerationTarget(ctx, document, evidence, now, freshness); err != nil {
		return generationHead{}, err
	}
	if freshness != nil && freshness.older {
		if previous == nil || previous.Log != log.Number || previous.Size <= evidence.Size || previous.frozen() {
			return generationHead{}, ErrState
		}
		if evidence.Partition != nil {
			if len(evidence.PreviousConsistency) != 0 || evidence.Partition.Verify(evidence.Size, evidence.Root, previous.Size, previous.Root) != nil {
				return generationHead{}, ErrContinuityProof
			}
		} else if !merkle.VerifyConsistency(previous.Size, 0, evidence.Size, evidence.PreviousConsistency, evidence.Root, previous.Root) {
			return generationHead{}, ErrContinuityProof
		}
	} else if err := checkExtension(document, log.Number, previous, evidence); err != nil {
		return generationHead{}, err
	}
	if len(log.Retained) > 0 && evidence.Size < log.Retained[len(log.Retained)-1].Size {
		return generationHead{}, errors.Join(ErrState, ErrRetention)
	}
	if err := log.checkValidationTarget(document, evidence); err != nil {
		return generationHead{}, err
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
	head := generationHead{Log: log.Number, Size: evidence.Size, Root: evidence.Root}
	if freshness != nil {
		head.Attestation = freshness.id
	}
	if previous != nil {
		head.Resolved = previous.Resolved
		if previous.Size == head.Size {
			head.Attestation = previous.Attestation
		}
	}
	return head, ctx.Err()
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

// checkExtension receives only authenticated targets. It never substitutes a
// cosigner witness size, a landmark boundary or a transport cursor for N.
func checkExtension(d TrustGenerationV1, log uint16, h *generationHead, e GenerationLogEvidence) error {
	if h != nil && (h.Log != log || h.frozen()) {
		return ErrState
	}
	if h != nil && h.Size == e.Size && h.Root != e.Root {
		if d.Continuity != nil {
			return ErrDivergence
		}
		return ErrRollback
	}
	if e.Partition != nil && (d.Continuity == nil || len(e.PreviousConsistency) != 0) {
		return ErrState
	}
	if h == nil || h.Size == 0 {
		if d.Continuity != nil && !d.Continuity.AllowBootstrap || len(e.PreviousConsistency) != 0 || e.Partition != nil {
			return ErrState
		}
		return nil
	}
	if h.Size > e.Size {
		return errors.Join(ErrOlderCheckpoint, ErrRollback)
	}
	if e.Partition != nil {
		if e.Partition.Verify(h.Size, h.Root, e.Size, e.Root) != nil {
			return errors.Join(ErrContinuityProof, ErrRollback)
		}
	} else if !merkle.VerifyConsistency(e.Size, 0, h.Size, e.PreviousConsistency, h.Root, e.Root) {
		return errors.Join(ErrContinuityProof, ErrRollback)
	}
	return nil
}

// authenticateGenerationTarget checks statements independently of any
// transport-provided branch. It never grants permission to advance a head.
func authenticateGenerationTarget(ctx context.Context, document TrustGenerationV1, evidence GenerationLogEvidence, now time.Time, freshness *generationCheckpointFreshness) error {
	if evidence.Size == 0 || evidence.Size > merkle.MaxTreeSize || (len(evidence.Cosigners) == 0) != (evidence.LDP != nil) || len(evidence.Cosigners) > document.Limits.MaxCosignatures {
		return ErrState
	}
	policy, err := document.policyForLog(evidence.Number, now)
	if err != nil || policy.ValidateStructure() != nil {
		return ErrState
	}
	origin, err := certificate.LogOrigin(document.Instance.CAID, evidence.Number)
	if err != nil {
		return err
	}
	votes := make(map[string]bool)
	policyVotes := make(map[string]bool)
	var stamps [][32]byte
	add := func(signer certificate.PolicyCosigner, size uint64, root merkle.Hash, timestamp uint64, signature []byte) bool {
		if freshness != nil {
			if timestamp == 0 || timestamp > uint64(now.Add(freshness.futureSkew).Unix()) {
				return false
			}
			if time.Unix(int64(timestamp), 0).After(now.Add(-max(freshness.policyAge, freshness.maxAge))) {
				policyVotes[string(signer.ID)] = true
			}
			if freshness.include(timestamp, now) == nil {
				votes[string(signer.ID)] = true
			}
		}
		stamps = append(stamps, statementDigest(signer, size, root, timestamp, signature))
		return true
	}
	if evidence.LDP != nil {
		if document.Continuity == nil || !document.AllowsSource("ldp-amendment-v3") || freshness == nil || evidence.LDP.Size != evidence.Size || evidence.LDP.Root != evidence.Root {
			return ErrState
		}
		indices, err := ldp.ComparisonVotes(*evidence.LDP, policy, now, ldp.Freshness{MaxAge: freshness.maxAge, MaxFutureSkew: freshness.futureSkew})
		if err != nil {
			return err
		}
		for _, i := range indices {
			sig := evidence.LDP.Signatures[i]
			for _, p := range policy.Cosigners {
				if bytes.Equal(sig.ID, p.ID) {
					if !add(p, evidence.Size, evidence.Root, sig.Timestamp, sig.Signature) {
						return ErrState
					}
					break
				}
			}
		}
	} else {
		verified := make(map[string]bool, len(evidence.Cosigners))
		// Every recognized line of a multi-signer note must have an
		// explicit vote binding that same note. An SDK caller cannot
		// silently strip an invalid optional signer by omitting its ID.
		notes := make(map[string][]byte, len(evidence.Cosigners))
		for _, item := range evidence.Cosigners {
			id := string(item.ID)
			if _, exists := notes[id]; exists {
				return ErrState
			}
			notes[id] = item.Note
		}
		checked := make(map[string]bool)
		for _, item := range evidence.Cosigners {
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(item.Note) == 0 || len(item.Note) > document.Limits.MaxProofBytes ||
				len(item.Consistency) > maxGenerationProofHashes {
				return ErrLimit
			}
			if !checked[string(item.Note)] {
				for _, signer := range policy.Cosigners {
					name, err := certificate.Name(signer.ID)
					if err != nil {
						return err
					}
					present, err := cosign.CheckpointSignerPresent(item.Note, name)
					if err != nil || present && !bytes.Equal(notes[string(signer.ID)], item.Note) {
						return ErrState
					}
				}
				checked[string(item.Note)] = true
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
			name, err := certificate.Name(approved.ID)
			if err != nil {
				return err
			}
			checkpoint, signature, err := cosign.ParseCheckpointNote(item.Note, origin, name, approved.Public)
			optional := document.Continuity != nil && !approved.Required
			if optional && errors.Is(err, cosign.ErrRejectedVote) {
				continue
			}
			if err != nil || checkpoint.Size < evidence.Size ||
				!merkle.VerifyConsistency(checkpoint.Size, 0, evidence.Size, item.Consistency, evidence.Root, checkpoint.Root) {
				return ErrState
			}
			if !add(*approved, checkpoint.Size, checkpoint.Root, signature.Timestamp, signature.Bytes) {
				if optional {
					continue
				}
				return ErrState
			}
			verified[string(item.ID)] = true
		}
		if len(verified) < policy.MinimumValid {
			return ErrState
		}
		for _, signer := range policy.Cosigners {
			if signer.Required && !verified[string(signer.ID)] {
				return ErrState
			}
		}
	}

	if freshness != nil {
		id, err := document.Instance.Identity()
		if err != nil {
			return err
		}
		freshness.id = attestationDigest(id, evidence, stamps)
		freshness.stale = len(votes) < policy.MinimumValid
		freshness.policyStale = len(policyVotes) < policy.MinimumValid
		for _, p := range policy.Cosigners {
			if p.Required && !policyVotes[string(p.ID)] {
				freshness.policyStale = true
			}
			if p.Required && !votes[string(p.ID)] {
				freshness.stale = true
			}
		}
		if freshness.stale && !freshness.compareOnly {
			if evidence.LDP != nil {
				return ldp.ErrEncoding
			}
			return ErrState
		}
	}
	return ctx.Err()
}
