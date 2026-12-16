// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"crypto"
	"crypto/rand"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrSigner = errors.New("mtc cosign: ML-DSA-44 signer unavailable")

// Signature is an MTC subtree statement. Bytes contains the raw ML-DSA-44
// signature, not the C2SP note envelope.
type Signature struct {
	Name      string
	Timestamp uint64
	Bytes     []byte
}

// Signer holds only a crypto.Signer reference. Key provisioning, storage and
// non-exportability remain the responsibility of the configured KMS.
type Signer struct {
	name    string
	private crypto.Signer
	public  *mldsa.PublicKey
}

func NewSigner(name string, private crypto.Signer) (*Signer, error) {
	if !mldsa.Supported || !validName(name) || private == nil {
		return nil, ErrSigner
	}
	public, ok := private.Public().(*mldsa.PublicKey)
	if !ok || public == nil || public.Parameters().String() != "ML-DSA-44" ||
		len(public.Bytes()) != mldsa.MLDSA44PublicKeySize {
		return nil, ErrSigner
	}
	return &Signer{name: name, private: private, public: public}, nil
}

func (s *Signer) Public() *mldsa.PublicKey {
	if s == nil {
		return nil
	}
	return s.public
}

func (s *Signer) PublicName() string {
	if s == nil {
		return ""
	}
	return s.name
}

// Sign emits and immediately verifies a signature over the exact MTC -09
// CosignedSubtree message. A positive timestamp is permitted only for a full
// checkpoint rooted at start zero; callers must ensure end is their largest
// observed tree size before making that stronger statement.
func (s *Signer) Sign(origin string, timestamp, start, end uint64, hash merkle.Hash) (Signature, error) {
	if s == nil || s.private == nil || s.public == nil {
		return Signature{}, ErrSigner
	}
	message, err := Message(s.name, origin, timestamp, start, end, hash)
	if err != nil {
		return Signature{}, err
	}
	signature, err := s.private.Sign(rand.Reader, message, &mldsa.Options{})
	if err != nil {
		return Signature{}, err
	}
	if len(signature) != mldsa.MLDSA44SignatureSize ||
		mldsa.Verify(s.public, message, signature, &mldsa.Options{}) != nil {
		return Signature{}, ErrSigner
	}
	return Signature{Name: s.name, Timestamp: timestamp, Bytes: signature}, nil
}

func Verify(public *mldsa.PublicKey, signature Signature, origin string,
	start, end uint64, hash merkle.Hash,
) error {
	if !mldsa.Supported || public == nil ||
		public.Parameters().String() != "ML-DSA-44" ||
		len(signature.Bytes) != mldsa.MLDSA44SignatureSize {
		return ErrSigner
	}
	message, err := Message(signature.Name, origin, signature.Timestamp, start, end, hash)
	if err != nil {
		return err
	}
	return mldsa.Verify(public, message, signature.Bytes, &mldsa.Options{})
}

func (s *Signer) NoteLine(signature Signature) ([]byte, error) {
	if s == nil || s.public == nil || signature.Name != s.name {
		return nil, ErrSigner
	}
	return NoteLine(s.name, s.public.Bytes(), signature.Timestamp, signature.Bytes)
}
