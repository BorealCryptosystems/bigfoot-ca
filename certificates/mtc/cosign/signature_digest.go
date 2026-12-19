// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// SignatureDigest binds the exact signer name, timestamp and raw ML-DSA-44
// signature bytes. It is an identity for a verified result, not a substitute
// for cryptographic verification of that result.
func SignatureDigest(signature Signature) ([32]byte, error) {
	if !validName(signature.Name) ||
		len(signature.Bytes) != mldsa.MLDSA44SignatureSize {
		return [32]byte{}, ErrSigner
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("bigfoot-ca/mtc-signature-digest/v1\x00"))
	_, _ = hash.Write([]byte{byte(len(signature.Name))})
	_, _ = hash.Write([]byte(signature.Name))
	var timestamp [8]byte
	binary.BigEndian.PutUint64(timestamp[:], signature.Timestamp)
	_, _ = hash.Write(timestamp[:])
	_, _ = hash.Write(signature.Bytes)
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest, nil
}
