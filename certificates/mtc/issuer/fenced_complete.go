// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type mirrorSubtreeReceipt struct {
	Version   int
	Claim     effect.Claim
	State     checkpoint.State
	Signature cosign.Signature
	Found     bool
}

func mirrorSubtreeClaim(generation uint64, reference checkpoint.State,
	referenceSignature cosign.Signature, start, end uint64,
	hash merkle.Hash, proof []merkle.Hash, keyHash [32]byte,
) (effect.Claim, error) {
	if generation == 0 || reference.Validate() != nil ||
		!merkle.ValidSubtree(start, end) || start == end ||
		end > reference.Size || len(proof) > 63 {
		return effect.Claim{}, effect.ErrInvalid
	}
	digest, err := mirror.SubtreeDigest(reference, referenceSignature,
		start, end, hash, proof)
	if err != nil {
		return effect.Claim{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte("bigfoot-ca/mtc-mirror-subtree-id/v2\x00"))
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], uint64(len(reference.Origin)))
	_, _ = h.Write(number[:])
	_, _ = h.Write([]byte(reference.Origin))
	binary.BigEndian.PutUint64(number[:], start)
	_, _ = h.Write(number[:])
	binary.BigEndian.PutUint64(number[:], end)
	_, _ = h.Write(number[:])
	_, _ = h.Write(hash[:])
	_, _ = h.Write(keyHash[:])
	var id [32]byte
	copy(id[:], h.Sum(nil))
	return effect.Claim{
		Generation: generation,
		ID:         id,
		Kind:       mirror.SubtreeEffectKind,
		Digest:     digest,
	}, nil
}

func (issuer *Issuer) verifyMirrorSubtreeReceipt(wire []byte,
	claim effect.Claim, expected *checkpoint.State,
	start, end uint64, hash merkle.Hash,
) (cosign.Signature, error) {
	if len(wire) == 0 || len(wire) > 16<<10 {
		return cosign.Signature{}, ErrInvalid
	}
	var receipt mirrorSubtreeReceipt
	if json.Unmarshal(wire, &receipt) != nil {
		return cosign.Signature{}, ErrInvalid
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, wire) ||
		receipt.Version != 2 || receipt.Claim != claim ||
		!receipt.Found || receipt.State.Validate() != nil ||
		receipt.State.Origin != issuer.Origin() ||
		receipt.State.Size < end ||
		receipt.Signature.Timestamp != 0 {
		return cosign.Signature{}, ErrInvalid
	}
	if expected != nil && receipt.State != *expected {
		return cosign.Signature{}, ErrInvalid
	}
	root, err := issuer.journal.RootAt(receipt.State.Size)
	if err != nil || root != receipt.State.Root {
		return cosign.Signature{}, ErrInvalid
	}
	name, err := certificate.Name(issuer.trust.MirrorID)
	if err != nil || receipt.Signature.Name != name ||
		cosign.Verify(issuer.trust.MirrorPublic, receipt.Signature,
			receipt.State.Origin, start, end, hash) != nil {
		return cosign.Signature{}, ErrInvalid
	}
	return receipt.Signature, nil
}

func (issuer *Issuer) mirrorSubtreeReadback(ctx context.Context,
	claim effect.Claim, expected *checkpoint.State,
	start, end uint64, hash merkle.Hash,
) ([]byte, cosign.Signature, error) {
	result, found, err := issuer.mirror.(fencedMirror).LookupFencedEffect(
		ctx, claim)
	if err != nil || !found || !result.Complete ||
		result.Claim != claim {
		return nil, cosign.Signature{}, errors.Join(err,
			effect.ErrUnresolved)
	}
	signature, err := issuer.verifyMirrorSubtreeReceipt(result.Bytes,
		claim, expected, start, end, hash)
	if err != nil {
		return nil, cosign.Signature{}, err
	}
	return result.Bytes, signature, nil
}

// signMirrorSubtreeFenced never repeats a mutating RPC for a claimed effect.
// Historical complete receipts may be read after an owner generation change;
// that read grants no right to create another signature.
func (issuer *Issuer) signMirrorSubtreeFenced(ctx context.Context,
	effects CompletionEffectClaimer,
	reference checkpoint.State, referenceSignature cosign.Signature,
	start, end uint64, hash merkle.Hash, proof []merkle.Hash,
) (cosign.Signature, effect.Claim, [32]byte, error) {
	if issuer == nil || effects == nil || ctx == nil ||
		ctx.Err() != nil || reference.Origin != issuer.Origin() ||
		cosign.Verify(issuer.trust.MirrorPublic,
			referenceSignature, reference.Origin, 0,
			reference.Size, reference.Root) != nil {
		return cosign.Signature{}, effect.Claim{}, [32]byte{}, ErrInvalid
	}
	name, err := certificate.Name(issuer.trust.MirrorID)
	if err != nil || referenceSignature.Name != name {
		return cosign.Signature{}, effect.Claim{}, [32]byte{}, ErrInvalid
	}
	claim, err := mirrorSubtreeClaim(effects.Generation(),
		reference, referenceSignature, start, end, hash, proof,
		sha256.Sum256(issuer.trust.MirrorPublic.Bytes()))
	if err != nil {
		return cosign.Signature{}, effect.Claim{}, [32]byte{}, err
	}
	historical, stored, historicalErr := effects.CompletedEffect(claim.ID)
	if historicalErr == nil {
		if historical.ID != claim.ID || historical.Kind != claim.Kind {
			return cosign.Signature{}, claim, [32]byte{}, effect.ErrConflict
		}
		remote, signature, err := issuer.mirrorSubtreeReadback(ctx,
			historical, nil, start, end, hash)
		if err != nil || !bytes.Equal(remote, stored) {
			return cosign.Signature{}, claim, [32]byte{}, errors.Join(err,
				effect.ErrConflict)
		}
		return signature, historical, sha256.Sum256(remote), nil
	}
	stored, complete, resultErr := effects.Result(claim)
	if complete {
		remote, signature, err := issuer.mirrorSubtreeReadback(ctx,
			claim, &reference, start, end, hash)
		if err != nil || resultErr != nil ||
			!bytes.Equal(remote, stored) {
			return cosign.Signature{}, claim, [32]byte{}, errors.Join(err,
				resultErr, effect.ErrConflict)
		}
		return signature, claim, sha256.Sum256(remote), nil
	}
	if resultErr == nil {
		remote, signature, err := issuer.mirrorSubtreeReadback(ctx,
			claim, &reference, start, end, hash)
		if err != nil {
			return cosign.Signature{}, claim, [32]byte{}, err
		}
		if err := effects.Complete(claim, remote); err != nil {
			return cosign.Signature{}, claim, [32]byte{}, err
		}
		return signature, claim, sha256.Sum256(remote), nil
	}
	if err := effects.Claim(claim); err != nil {
		return cosign.Signature{}, claim, [32]byte{},
			errors.Join(resultErr, err)
	}
	issued, rpcErr := issuer.mirror.(fencedMirror).SignSubtreeFenced(
		ctx, claim, reference, referenceSignature, start, end, hash, proof)
	remote, signature, err := issuer.mirrorSubtreeReadback(ctx,
		claim, &reference, start, end, hash)
	if err != nil {
		return cosign.Signature{}, claim, [32]byte{},
			errors.Join(rpcErr, err)
	}
	if rpcErr == nil && (!bytes.Equal(issued.Bytes, signature.Bytes) ||
		issued.Name != signature.Name ||
		issued.Timestamp != signature.Timestamp) {
		return cosign.Signature{}, claim, [32]byte{}, effect.ErrConflict
	}
	if err := effects.Complete(claim, remote); err != nil {
		return cosign.Signature{}, claim, [32]byte{}, err
	}
	return signature, claim, sha256.Sum256(remote), nil
}
