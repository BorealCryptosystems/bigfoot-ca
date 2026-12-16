// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// pathSLHSignedCertificate is a parsed path object, not a trust decision.
// The subject key and the issuer's signature algorithm are independent.
// Go X.509 may return a nil PublicKey for an SLH SPKI, so no path decision
// may compare its metadata PublicKey fields.
type pathSLHSignedCertificate struct {
	metadata         *x509.Certificate
	subjectKey       crypto.PublicKey
	subjectSPKI      []byte
	signatureProfile slhdsa.Profile
	signature        []byte
}

func parseSLHSignedCertificate(der []byte, limits DERLimits) (*pathSLHSignedCertificate, error) {
	if err := validateDER(der, limits); err != nil {
		return nil, ErrChain
	}
	fields, err := splitSequence(der)
	if err != nil || len(fields) != 3 || fields[0].tag != 0x30 ||
		fields[1].tag != 0x30 || fields[2].tag != 0x03 {
		return nil, ErrChain
	}
	metadata, err := x509.ParseCertificate(der)
	if err != nil || !bytes.Equal(metadata.RawTBSCertificate, fields[0].full) {
		return nil, ErrChain
	}
	var algorithm pkix.AlgorithmIdentifier
	if rest, err := asn1.Unmarshal(fields[1].full, &algorithm); err != nil ||
		len(rest) != 0 || len(algorithm.Parameters.FullBytes) != 0 {
		return nil, ErrChain
	}
	profile, err := slhdsa.ProfileByOID(algorithm.Algorithm)
	if err != nil {
		return nil, ErrChain
	}
	tbsFields, err := splitSequence(metadata.RawTBSCertificate)
	if err != nil || len(tbsFields) < 7 {
		return nil, ErrChain
	}
	algorithmIndex := 1
	if tbsFields[0].tag == 0xa0 {
		algorithmIndex++
	}
	if len(tbsFields) <= algorithmIndex ||
		!bytes.Equal(tbsFields[algorithmIndex].full, fields[1].full) {
		return nil, ErrChain
	}
	signature, err := parseAlignedBits(fields[2])
	if err != nil || len(signature) != profile.SignatureSize() {
		return nil, ErrChain
	}
	var subjectKey crypto.PublicKey
	if key, err := slhdsa.ParseSPKI(metadata.RawSubjectPublicKeyInfo); err == nil {
		subjectKey = key
	} else if metadata.PublicKey != nil {
		subjectKey = metadata.PublicKey
	} else {
		return nil, ErrChain
	}
	return &pathSLHSignedCertificate{
		metadata:         metadata,
		subjectKey:       subjectKey,
		subjectSPKI:      bytes.Clone(metadata.RawSubjectPublicKeyInfo),
		signatureProfile: profile,
		signature:        bytes.Clone(signature),
	}, nil
}

func (certificate *pathSLHSignedCertificate) verifySignature(issuer *slhdsa.PublicKey) error {
	if certificate == nil || certificate.metadata == nil || issuer == nil {
		return ErrChain
	}
	if err := slhdsa.Verify(issuer, certificate.signatureProfile,
		certificate.metadata.RawTBSCertificate, certificate.signature); err != nil {
		return ErrChain
	}
	return nil
}
