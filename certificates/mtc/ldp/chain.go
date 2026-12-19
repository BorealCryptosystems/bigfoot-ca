// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"

// VerifyChain checks that every response proof links the certificate's
// reconstructed source subtree to the response checkpoint. It does not
// authenticate the checkpoint or the C2SP landmark list; callers must verify
// both against their independently configured trust policy before acceptance.
func VerifyChain(response Response, source merkle.Interval,
	sourceRoot merkle.Hash,
) error {
	if source.Start == source.End || !merkle.ValidSubtree(source.Start,
		source.End) || len(response.Proofs) == 0 {
		return ErrEncoding
	}
	previousSize := uint64(0)
	previousRoot := merkle.Hash{}
	for index, proof := range response.Proofs {
		if index == 0 {
			if proof.Source != source || proof.SourceRoot != sourceRoot {
				return ErrEncoding
			}
		} else if proof.Source.Start != 0 ||
			proof.Source.End != previousSize ||
			proof.SourceRoot != previousRoot ||
			proof.TargetSize <= previousSize {
			return ErrEncoding
		}
		if proof.TargetSize < proof.Source.End ||
			!merkle.VerifyConsistency(proof.TargetSize,
				proof.Source.Start, proof.Source.End,
				proof.Consistency, proof.SourceRoot, proof.TargetRoot) {
			return ErrEncoding
		}
		previousSize = proof.TargetSize
		previousRoot = proof.TargetRoot
	}
	if previousSize != response.Checkpoint.Size ||
		previousRoot != response.Checkpoint.Root {
		return ErrEncoding
	}
	return nil
}
