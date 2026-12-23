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

type activationSigner interface {
	Profile() composite.Profile
	Sign([]byte, []byte) ([]byte, error)
}

// ProveCompositeIssuer binds both signatures to an issuing CA certificate.
func ProveCompositeIssuer(issuer *composite.Certificate, signer activationSigner) error {
	return proveCompositeRole(issuer, signer, "x509-ca")
}

// ProveCompositeCRLIssuer verifies the key in a dedicated revocation context.
func ProveCompositeCRLIssuer(issuer *composite.Certificate, signer activationSigner) error {
	return proveCompositeRole(issuer, signer, "x509-crl")
}

func proveCompositeRole(issuer *composite.Certificate, signer activationSigner, role string) error {
	if issuer == nil || issuer.SubjectPublicKey() == nil || signer == nil || issuer.SubjectPublicKey().Profile() != signer.Profile() {
		return errors.New("invalid composite issuer binding")
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return errors.New("composite issuer challenge unavailable")
	}
	metadata, err := issuer.Metadata()
	if err != nil || len(metadata.RawSubjectPublicKeyInfo) == 0 {
		return errors.New("composite issuer identity unavailable")
	}
	identity := sha256.Sum256(metadata.RawSubjectPublicKeyInfo)
	certificate := sha256.Sum256(issuer.RawDER())
	message := []byte("Bigfoot CA\x00issuer-activation\x00v1\x00" + role + "\x00")
	message = binary.BigEndian.AppendUint32(message, uint32(signer.Profile()))
	message = append(message, identity[:]...)
	message = append(message, certificate[:]...)
	message = append(message, challenge[:]...)
	signature, err := signer.Sign(message, nil)
	if err != nil || composite.Verify(issuer.SubjectPublicKey(), message, signature, nil) != nil {
		return errors.New("composite issuer activation proof failed")
	}
	return nil
}
