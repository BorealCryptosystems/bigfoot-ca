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

// pathSignedCertificate is the closed internal variant consumed by the one
// path engine. Exactly one certificate representation is present. The
// exported composite Certificate remains unchanged; its path entry never
// selects a plain DER variant.
type pathSignedCertificate struct {
	composite       *Certificate
	issuerSignature *signedDER
	slh             *pathSLHSignedCertificate
	classical       *x509.Certificate
	subjectKey      crypto.PublicKey
	extensions      []DERExtension
}

func parsePathSignedCertificate(der []byte, limits DERLimits, allowSLH bool) (pathSignedCertificate, error) {
	if !allowSLH {
		certificate, err := ParseCertificate(der, limits)
		if err != nil {
			return pathSignedCertificate{}, ErrChain
		}
		return pathSignedCertificate{
			composite:  certificate,
			subjectKey: certificate.SubjectPublicKey(),
			extensions: certificate.Extensions(),
		}, nil
	}
	if err := validateDER(der, limits); err != nil {
		return pathSignedCertificate{}, ErrChain
	}
	outer, err := splitSequence(der)
	if err != nil || len(outer) != 3 || outer[0].tag != 0x30 || outer[1].tag != 0x30 {
		return pathSignedCertificate{}, ErrChain
	}
	var algorithm pkix.AlgorithmIdentifier
	if rest, err := asn1.Unmarshal(outer[1].full, &algorithm); err != nil || len(rest) != 0 ||
		IsRFC10073OID(algorithm.Algorithm) {
		return pathSignedCertificate{}, ErrChain
	}
	metadata, err := x509.ParseCertificate(der)
	if err != nil || !bytes.Equal(metadata.RawTBSCertificate, outer[0].full) {
		return pathSignedCertificate{}, ErrChain
	}
	fields, err := splitSequence(metadata.RawTBSCertificate)
	if err != nil || len(fields) < 6 {
		return pathSignedCertificate{}, ErrChain
	}
	algorithmIndex := 1
	if fields[0].tag == 0xa0 {
		algorithmIndex++
	}
	if len(fields) <= algorithmIndex ||
		!bytes.Equal(fields[algorithmIndex].full, outer[1].full) {
		return pathSignedCertificate{}, ErrChain
	}
	var subject struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(metadata.RawSubjectPublicKeyInfo, &subject); err != nil ||
		len(rest) != 0 || IsRFC10073OID(subject.Algorithm.Algorithm) {
		return pathSignedCertificate{}, ErrChain
	}
	var slh *pathSLHSignedCertificate
	if _, err := slhdsa.ProfileByOID(algorithm.Algorithm); err == nil {
		slh, err = parseSLHSignedCertificate(der, limits)
		if err != nil {
			return pathSignedCertificate{}, ErrChain
		}
	} else if metadata.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		return pathSignedCertificate{}, ErrChain
	}
	var subjectKey crypto.PublicKey
	if slh != nil {
		subjectKey = slh.subjectKey
	} else if key, err := slhdsa.ParseSPKI(metadata.RawSubjectPublicKeyInfo); err == nil {
		subjectKey = key
	} else {
		subjectKey = metadata.PublicKey
	}
	if subjectKey == nil {
		return pathSignedCertificate{}, ErrChain
	}
	tail := 6
	if len(fields) > 0 && fields[0].tag == 0xa0 {
		tail++
	}
	if len(fields) < tail {
		return pathSignedCertificate{}, ErrChain
	}
	extensions, err := parseCertificateExtensions(fields[tail:])
	if err != nil {
		return pathSignedCertificate{}, ErrChain
	}
	classical := metadata
	if slh != nil {
		classical = nil
	}
	return pathSignedCertificate{
		slh:        slh,
		classical:  classical,
		subjectKey: subjectKey,
		extensions: extensions,
	}, nil
}

func (certificate pathSignedCertificate) TBS() []byte {
	if certificate.composite != nil {
		return certificate.composite.TBS()
	}
	if certificate.classical != nil {
		return bytes.Clone(certificate.classical.RawTBSCertificate)
	}
	if certificate.slh != nil {
		return bytes.Clone(certificate.slh.metadata.RawTBSCertificate)
	}
	return nil
}

func (certificate pathSignedCertificate) Extensions() []DERExtension {
	return copyExtensions(certificate.extensions)
}

func (certificate pathSignedCertificate) subjectProfile() Profile {
	if key, ok := certificate.subjectKey.(*PublicKey); ok {
		return key.Profile()
	}
	if certificate.composite != nil {
		return certificate.composite.subjectProfile()
	}
	return 0
}

func (certificate pathSignedCertificate) hasSLH() bool {
	if certificate.slh != nil {
		return true
	}
	_, ok := certificate.subjectKey.(*slhdsa.PublicKey)
	return ok
}

// x509SignatureIssuer returns the validated X.509 view when the subject key
// can verify a non-SLH signature. A certificate signed by SLH may itself
// carry a classical subject key; its SLH variant owns that metadata.
func (certificate pathSignedCertificate) x509SignatureIssuer() *x509.Certificate {
	if certificate.subjectKey == nil {
		return nil
	}
	var metadata *x509.Certificate
	if certificate.classical != nil {
		metadata = certificate.classical
	} else if certificate.slh != nil {
		metadata = certificate.slh.metadata
	}
	if metadata == nil || metadata.PublicKey == nil {
		return nil
	}
	return metadata
}

func (certificate pathSignedCertificate) verifySignature(issuer pathSignedCertificate) error {
	if certificate.issuerSignature != nil {
		key, ok := issuer.subjectKey.(*PublicKey)
		if !ok || certificate.issuerSignature.VerifySignature(key) != nil {
			return ErrChain
		}
		return nil
	}
	if certificate.composite != nil {
		if issuer.composite == nil ||
			certificate.composite.VerifySignature(issuer.composite.SubjectPublicKey()) != nil {
			return ErrChain
		}
		return nil
	}
	if certificate.slh != nil {
		key, ok := issuer.subjectKey.(*slhdsa.PublicKey)
		if !ok || certificate.slh.verifySignature(key) != nil {
			return ErrChain
		}
		return nil
	}
	issuerMetadata := issuer.x509SignatureIssuer()
	if certificate.classical == nil || issuerMetadata == nil ||
		issuerMetadata.CheckSignature(certificate.classical.SignatureAlgorithm,
			certificate.classical.RawTBSCertificate,
			certificate.classical.Signature) != nil {
		return ErrChain
	}
	return nil
}
