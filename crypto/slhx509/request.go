// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package slhx509

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

var ErrRequest = errors.New("slhx509: invalid SLH-DSA certificate request")

// Request retains the signed PKCS#10 bytes and a metadata view. A successfully
// parsed request is not authorized for issuance until VerifySignature succeeds
// and the CA applies its provisioner policy.
type Request struct {
	metadata  *x509.CertificateRequest
	public    *slhdsa.PublicKey
	signature []byte
}

// ParseRequest requires a positive caller-selected DER bound, an RFC 9909
// subject key, and the same exact profile in the request signature.
func ParseRequest(der []byte, maxDERBytes int) (*Request, error) {
	if maxDERBytes <= 0 || len(der) == 0 || len(der) > maxDERBytes {
		return nil, ErrRequest
	}
	metadata, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("%w: PKCS#10 structure: %v", ErrRequest, err)
	}
	public, err := slhdsa.ParseSPKI(metadata.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, fmt.Errorf("%w: subject key: %v", ErrRequest, err)
	}
	var outer struct {
		Info      asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &outer); err != nil || len(rest) != 0 ||
		outer.Info.Class != asn1.ClassUniversal || outer.Info.Tag != asn1.TagSequence ||
		outer.Algorithm.Class != asn1.ClassUniversal || outer.Algorithm.Tag != asn1.TagSequence ||
		!bytes.Equal(outer.Info.FullBytes, metadata.RawTBSCertificateRequest) {
		return nil, ErrRequest
	}
	profile, err := parseAlgorithm(outer.Algorithm.FullBytes)
	if err != nil || profile != public.Profile() ||
		outer.Signature.BitLength != 8*len(outer.Signature.Bytes) ||
		len(outer.Signature.Bytes) != profile.SignatureSize() {
		return nil, ErrRequest
	}
	return &Request{
		metadata:  metadata,
		public:    public,
		signature: bytes.Clone(outer.Signature.Bytes),
	}, nil
}

// VerifySignature proves possession of the request's profile-bound key.
func (request *Request) VerifySignature() error {
	if request == nil || request.public == nil {
		return ErrRequest
	}
	if err := slhdsa.Verify(request.public, request.public.Profile(),
		request.metadata.RawTBSCertificateRequest, request.signature); err != nil {
		return fmt.Errorf("%w: signature: %v", ErrRequest, err)
	}
	return nil
}

// PublicKey returns the profile-bound request key.
func (request *Request) PublicKey() *slhdsa.PublicKey {
	if request == nil {
		return nil
	}
	return request.public
}

// Metadata returns a new Go parse for subject and extension fields. Callers
// must still use VerifySignature before relying on any signed field.
func (request *Request) Metadata() (*x509.CertificateRequest, error) {
	if request == nil {
		return nil, ErrRequest
	}
	return x509.ParseCertificateRequest(bytes.Clone(request.metadata.Raw))
}
