// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"

// CompareSubjectKeys derives the relation for a linked operation from two
// complete, validated SPKIs. An extracted component has no SPKI of its own
// and cannot stand in for either subject. The caller must separately check
// profile constraints, key status and proof of possession.
func CompareSubjectKeys(previous, target identity.PublicKey) (Relation, error) {
	if previous.AlgorithmOID() == "" || target.AlgorithmOID() == "" {
		return 0, identity.ErrPublicKey
	}
	if previous.Equal(target) {
		return SameKey, nil
	}
	shared, err := previous.SharesMaterial(target)
	if err != nil {
		return 0, err
	}
	if shared {
		return SharedComponent, nil
	}
	return NewKey, nil
}
