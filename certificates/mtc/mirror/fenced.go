// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"encoding/json"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

const ApplyEffectKind byte = 3
const SubtreeEffectKind byte = 4

type fencedApplyInput struct {
	Candidate   checkpoint.Candidate
	Records     []ledger.Record
	Proof       []merkle.Hash
	CASignature cosign.Signature
}

type fencedSubtreeInput struct {
	Reference          checkpoint.State
	ReferenceSignature cosign.Signature
	Start              uint64
	End                uint64
	Hash               merkle.Hash
	Proof              []merkle.Hash
}

type fencedSignatureResponse struct {
	Version   int
	Claim     effect.Claim
	State     checkpoint.State
	Signature cosign.Signature
	Found     bool
}

func ApplyDigest(candidate checkpoint.Candidate, records []ledger.Record,
	proof []merkle.Hash, caSignature cosign.Signature,
) ([32]byte, error) {
	return effect.PayloadDigest(ApplyEffectKind, fencedApplyInput{
		Candidate: candidate, Records: records, Proof: proof,
		CASignature: caSignature,
	})
}

func SubtreeDigest(reference checkpoint.State,
	referenceSignature cosign.Signature, start, end uint64,
	hash merkle.Hash, proof []merkle.Hash,
) ([32]byte, error) {
	return effect.PayloadDigest(SubtreeEffectKind, fencedSubtreeInput{
		Reference: reference, ReferenceSignature: referenceSignature,
		Start: start, End: end, Hash: hash, Proof: proof,
	})
}

func (r *Replica) beginFenced(claim effect.Claim) (effect.Result, bool, error) {
	var result effect.Result
	var first bool
	err := r.writeEffectScope(func(tx, physical database.WriteTransaction) error {
		if err := checkMirrorMode(tx, true); err != nil {
			return err
		}
		var err error
		result, first, err = r.beginEffect(physical, claim)
		return err
	})
	return result, first, err
}

func (r *Replica) completeFenced(claim effect.Claim, result []byte) error {
	return r.writeEffectScope(func(tx, physical database.WriteTransaction) error {
		if err := checkMirrorMode(tx, true); err != nil {
			return err
		}
		if r.family != nil {
			return effect.CompleteFamilyTransaction(physical, r.number, claim, result)
		}
		return effect.CompleteTransaction(physical, claim, result)
	})
}

func (r *Replica) LookupEffect(id [32]byte) (effect.Result, bool, error) {
	if r == nil || r.state == nil {
		return effect.Result{}, false, ErrReplica
	}
	var result effect.Result
	var found bool
	err := r.readEffectScope(func(_ database.ReadTransaction, physical database.ReadTransaction) error {
		var err error
		result, found, err = r.lookupEffect(physical, id)
		return err
	})
	return result, found, err
}

// ApplyFenced persists the input identity before applying entries and stores
// the exact signed response before acknowledging it. A lost response can be
// recovered from the mirror's durable checkpoint and signature, but a merely
// pending append cannot trigger a second signature automatically.
func (r *Replica) ApplyFenced(claim effect.Claim,
	candidate checkpoint.Candidate, records []ledger.Record,
	proof []merkle.Hash, caSignature cosign.Signature,
) ([]byte, error) {
	if r == nil || r.state == nil || claim.Kind != ApplyEffectKind ||
		candidate.Origin != r.origin || candidate.Validate() != nil ||
		len(records) == 0 || len(records) > r.maxBatch ||
		caSignature.Name != r.caName ||
		cosign.Verify(r.caPublic, caSignature, r.origin,
			0, candidate.Size, candidate.Root) != nil {
		return nil, ErrReplica
	}
	digest, err := ApplyDigest(candidate, records, proof, caSignature)
	if err != nil || claim.Digest != digest {
		return nil, ErrReplica
	}
	prior, first, err := r.beginFenced(claim)
	if err != nil {
		return nil, err
	}
	return r.finishFencedApply(claim, candidate, records, proof, caSignature, prior, first)
}

func (r *Replica) finishFencedApply(claim effect.Claim, candidate checkpoint.Candidate,
	records []ledger.Record, proof []merkle.Hash, caSignature cosign.Signature,
	prior effect.Result, first bool,
) ([]byte, error) {
	var err error
	if prior.Complete {
		return prior.Bytes, nil
	}
	var signature cosign.Signature
	if first {
		signature, err = r.apply(candidate, records, proof,
			caSignature, true)
		if err != nil {
			return nil, err
		}
	} else {
		var state checkpoint.State
		var found bool
		state, signature, found, err = r.LatestSignature()
		if err != nil {
			return nil, err
		}
		if !found || state != candidate.State {
			return nil, effect.ErrUnresolved
		}
	}
	response, err := json.Marshal(fencedSignatureResponse{
		Version: 2, Claim: claim, State: candidate.State,
		Signature: signature, Found: true,
	})
	if err != nil {
		return nil, err
	}
	if err := r.completeFenced(claim, response); err != nil {
		return nil, err
	}
	return response, nil
}

// SignSubtreeFenced never repeats a signature after an uncertain call. The
// mirror signer has no query-by-effect primitive, so an interrupted call
// without a durable response blocks handoff for explicit reconciliation.
func (r *Replica) SignSubtreeFenced(claim effect.Claim,
	reference checkpoint.State, referenceSignature cosign.Signature,
	start, end uint64, hash merkle.Hash, proof []merkle.Hash,
) ([]byte, error) {
	if r == nil || r.state == nil || claim.Kind != SubtreeEffectKind ||
		reference.Origin != r.origin || reference.Validate() != nil ||
		!merkle.ValidSubtree(start, end) || start == end ||
		end > reference.Size || len(proof) > 63 ||
		referenceSignature.Name != r.signer.PublicName() ||
		cosign.Verify(r.signer.Public(), referenceSignature, r.origin,
			0, reference.Size, reference.Root) != nil {
		return nil, ErrReplica
	}
	digest, err := SubtreeDigest(reference, referenceSignature,
		start, end, hash, proof)
	if err != nil || claim.Digest != digest {
		return nil, ErrReplica
	}
	prior, first, err := r.beginFenced(claim)
	if err != nil {
		return nil, err
	}
	if prior.Complete {
		return prior.Bytes, nil
	}
	if !first {
		return nil, effect.ErrUnresolved
	}
	signature, err := r.signSubtree(reference, referenceSignature,
		start, end, hash, proof, true)
	if err != nil {
		return nil, err
	}
	response, err := json.Marshal(fencedSignatureResponse{
		Version: 2, Claim: claim, State: reference,
		Signature: signature, Found: true,
	})
	if err != nil {
		return nil, err
	}
	if err := r.completeFenced(claim, response); err != nil {
		return nil, err
	}
	return response, nil
}
