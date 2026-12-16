// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package slhx509 parses RFC 9909 certificates without treating a successful
// Go X.509 parse as signature verification.
package slhx509

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

var ErrCertificate = errors.New("slhx509: invalid SLH-DSA certificate")

// Certificate keeps the exact signed bytes and a Go X.509 metadata view.
// Metadata is not a trust decision; VerifySignature and path validation are
// separate operations.
type Certificate struct {
	metadata         *x509.Certificate
	publicKey        *slhdsa.PublicKey
	signatureProfile slhdsa.Profile
	signature        []byte
}

// ParseCertificate accepts a complete DER certificate with one RFC 9909
// signature algorithm and one RFC 9909 subject key. maxDERBytes is the
// caller's positive boundary limit; no input is parsed past it. The subject
// and issuer profiles may differ.
func ParseCertificate(der []byte, maxDERBytes int) (*Certificate, error) {
	if maxDERBytes <= 0 || len(der) == 0 || len(der) > maxDERBytes {
		return nil, ErrCertificate
	}
	metadata, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: X.509 structure: %v", ErrCertificate, err)
	}
	publicKey, err := slhdsa.ParseSPKI(metadata.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, fmt.Errorf("%w: subject key: %v", ErrCertificate, err)
	}
	var outer struct {
		TBS       asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &outer); err != nil || len(rest) != 0 ||
		outer.TBS.Tag != asn1.TagSequence || outer.TBS.Class != asn1.ClassUniversal ||
		outer.Algorithm.Tag != asn1.TagSequence || outer.Algorithm.Class != asn1.ClassUniversal {
		return nil, ErrCertificate
	}
	profile, err := parseAlgorithm(outer.Algorithm.FullBytes)
	if err != nil {
		return nil, err
	}
	if outer.Signature.BitLength != 8*len(outer.Signature.Bytes) ||
		len(outer.Signature.Bytes) != profile.SignatureSize() {
		return nil, ErrCertificate
	}
	inner, err := tbsAlgorithm(outer.TBS.Bytes)
	if err != nil || !bytes.Equal(inner, outer.Algorithm.FullBytes) ||
		!bytes.Equal(metadata.RawTBSCertificate, outer.TBS.FullBytes) {
		return nil, ErrCertificate
	}
	return &Certificate{
		metadata:         metadata,
		publicKey:        publicKey,
		signatureProfile: profile,
		signature:        bytes.Clone(outer.Signature.Bytes),
	}, nil
}

func parseAlgorithm(der []byte) (slhdsa.Profile, error) {
	var algorithm pkix.AlgorithmIdentifier
	rest, err := asn1.Unmarshal(der, &algorithm)
	if err != nil || len(rest) != 0 || len(algorithm.Parameters.FullBytes) != 0 {
		return slhdsa.Profile{}, ErrCertificate
	}
	profile, err := slhdsa.ProfileByOID(algorithm.Algorithm)
	if err != nil {
		return slhdsa.Profile{}, ErrCertificate
	}
	return profile, nil
}

func tbsAlgorithm(content []byte) ([]byte, error) {
	var field asn1.RawValue
	var err error
	content, err = unmarshalField(content, &field)
	if err != nil {
		return nil, err
	}
	if field.Class == asn1.ClassContextSpecific && field.Tag == 0 {
		content, err = unmarshalField(content, &field)
		if err != nil {
			return nil, err
		}
	}
	if field.Class != asn1.ClassUniversal || field.Tag != asn1.TagInteger {
		return nil, ErrCertificate
	}
	content, err = unmarshalField(content, &field)
	if err != nil || field.Class != asn1.ClassUniversal || field.Tag != asn1.TagSequence {
		return nil, ErrCertificate
	}
	return bytes.Clone(field.FullBytes), nil
}

func unmarshalField(content []byte, field *asn1.RawValue) ([]byte, error) {
	rest, err := asn1.Unmarshal(content, field)
	if err != nil {
		return nil, ErrCertificate
	}
	return rest, nil
}

// Metadata returns a new Go parse for X.509 fields. Its unknown public and
// signature algorithm values must not be used to authorize this certificate.
func (certificate *Certificate) Metadata() (*x509.Certificate, error) {
	if certificate == nil {
		return nil, ErrCertificate
	}
	return x509.ParseCertificate(bytes.Clone(certificate.metadata.Raw))
}

// PublicKey returns the profile-bound subject key.
func (certificate *Certificate) PublicKey() *slhdsa.PublicKey {
	if certificate == nil {
		return nil
	}
	return certificate.publicKey
}

// SignatureProfile identifies the algorithm of the issuer's signature.
func (certificate *Certificate) SignatureProfile() slhdsa.Profile {
	if certificate == nil {
		return slhdsa.Profile{}
	}
	return certificate.signatureProfile
}

// VerifySignature checks the preserved TBSCertificate against an issuer key.
// It does not check issuer authorization, validity, trust or revocation.
func (certificate *Certificate) VerifySignature(issuer *slhdsa.PublicKey) error {
	if certificate == nil || issuer == nil {
		return ErrCertificate
	}
	if err := slhdsa.Verify(issuer, certificate.signatureProfile,
		certificate.metadata.RawTBSCertificate, certificate.signature); err != nil {
		return fmt.Errorf("%w: signature: %v", ErrCertificate, err)
	}
	return nil
}
