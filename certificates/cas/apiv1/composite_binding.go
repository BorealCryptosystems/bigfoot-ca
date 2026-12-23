// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// ProveCompositeIssuer binds both signatures to the certificate, independent
// of the provider's claims. The challenge is local and is never published.
func ProveCompositeIssuer(issuer *composite.Certificate, signer interface {
	Profile() composite.Profile
	Sign([]byte, []byte) ([]byte, error)
}) error {
	if issuer == nil || issuer.SubjectPublicKey() == nil || signer == nil || issuer.SubjectPublicKey().Profile() != signer.Profile() {
		return errors.New("invalid composite issuer binding")
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return errors.New("composite issuer challenge unavailable")
	}
	identity := sha256.Sum256(issuer.RawDER())
	message := []byte("Bigfoot CA\x00issuer-activation\x00v1\x00x509-ca\x00")
	message = binary.BigEndian.AppendUint32(message, uint32(signer.Profile()))
	message = append(message, identity[:]...)
	message = append(message, challenge[:]...)
	signature, err := signer.Sign(message, nil)
	if err != nil || composite.Verify(issuer.SubjectPublicKey(), message, signature, nil) != nil {
		return errors.New("composite issuer activation proof failed")
	}
	return nil
}
