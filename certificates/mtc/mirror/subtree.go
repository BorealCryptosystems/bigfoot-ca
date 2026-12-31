// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

// SignSubtree signs a verified historical subtree of an already mirrored
// checkpoint. Pending entries and unpublished roots are never eligible.
func (r *Replica) SignSubtree(reference checkpoint.State,
	referenceSignature cosign.Signature, start, end uint64,
	subtree merkle.Hash, proof []merkle.Hash,
) (cosign.Signature, error) {
	return r.signSubtree(reference, referenceSignature, start, end,
		subtree, proof, false)
}

func (r *Replica) signSubtree(reference checkpoint.State,
	referenceSignature cosign.Signature, start, end uint64,
	subtree merkle.Hash, proof []merkle.Hash, fenced bool,
) (cosign.Signature, error) {
	if r == nil || r.state == nil || r.log == nil || r.signer == nil ||
		reference.Origin != r.origin || reference.Validate() != nil ||
		!merkle.ValidSubtree(start, end) || start == end ||
		end > reference.Size || len(proof) > 63 ||
		referenceSignature.Name != r.signer.PublicName() ||
		cosign.Verify(r.signer.Public(), referenceSignature, r.origin,
			0, reference.Size, reference.Root) != nil ||
		!merkle.VerifyConsistency(reference.Size, start, end, proof,
			subtree, reference.Root) {
		return cosign.Signature{}, ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	current, err := r.State()
	if err != nil {
		return cosign.Signature{}, err
	}
	if reference.Size > current.Size {
		return cosign.Signature{}, ErrReplica
	}
	err = r.read(func(tx database.ReadTransaction) error {
		if err := checkMirrorMode(tx, fenced); err != nil {
			return err
		}
		key := sizeKey(reference.Size)
		storedRoot, storedRootErr := mirrorRecord(tx, checkpointsBucket, key[:])
		if storedRootErr != nil {
			return storedRootErr
		}
		if reference.Size == current.Size && !bytes.Equal(storedRoot, current.Root[:]) {
			return ledger.ErrCorrupt
		}
		if !bytes.Equal(storedRoot, reference.Root[:]) {
			return ErrReplica
		}
		return nil
	})
	if err != nil {
		return cosign.Signature{}, err
	}
	actual, err := r.log.RangeHash(start, end)
	if err != nil {
		return cosign.Signature{}, err
	}
	// Both the signature and proof were checked against a stored checkpoint.
	if actual != subtree {
		return cosign.Signature{}, ledger.ErrCorrupt
	}
	return r.signer.Sign(r.origin, 0, start, end, subtree)
}
