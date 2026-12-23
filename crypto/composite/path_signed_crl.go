// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// pathSignedCRL is the closed internal CRL variant. The CRL scope, reason,
// delta and indirect-signer rules remain in the existing path engine.
type pathSignedCRL struct {
	composite *RevocationList
	der       *pathDERCRL
}

type pathDERCRL struct {
	tbs                []byte
	signature          []byte
	slhProfile         slhdsa.Profile
	classicalAlgorithm x509.SignatureAlgorithm
	extensions         []DERExtension
	entries            []DERRevokedEntry
}

func parsePathSignedCRL(encoded []byte, limits DERLimits, allowSLH bool) (pathSignedCRL, error) {
	if !allowSLH {
		list, err := ParseRevocationList(encoded, limits)
		if err != nil {
			return pathSignedCRL{}, ErrChain
		}
		return pathSignedCRL{composite: list}, nil
	}
	if err := validateDER(encoded, limits); err != nil {
		return pathSignedCRL{}, ErrChain
	}
	outer, err := splitSequence(encoded)
	if err != nil || len(outer) != 3 || outer[0].tag != 0x30 ||
		outer[1].tag != 0x30 || outer[2].tag != 0x03 {
		return pathSignedCRL{}, ErrChain
	}
	var algorithm pkix.AlgorithmIdentifier
	if rest, err := asn1.Unmarshal(outer[1].full, &algorithm); err != nil || len(rest) != 0 ||
		IsRFC10073OID(algorithm.Algorithm) {
		return pathSignedCRL{}, ErrChain
	}
	tbsFields, err := splitSequence(outer[0].full)
	if err != nil {
		return pathSignedCRL{}, ErrChain
	}
	offset, err := crlVersionOffset(tbsFields)
	if err != nil || len(tbsFields) < offset+4 ||
		!bytes.Equal(tbsFields[offset].full, outer[1].full) {
		return pathSignedCRL{}, ErrChain
	}
	signature, err := parseAlignedBits(outer[2])
	if err != nil {
		return pathSignedCRL{}, ErrChain
	}
	result := &pathDERCRL{
		tbs:       bytes.Clone(outer[0].full),
		signature: bytes.Clone(signature),
	}
	if profile, err := slhdsa.ProfileByOID(algorithm.Algorithm); err == nil {
		if len(algorithm.Parameters.FullBytes) != 0 || len(signature) != profile.SignatureSize() {
			return pathSignedCRL{}, ErrChain
		}
		result.slhProfile = profile
	} else {
		metadata, err := x509.ParseRevocationList(encoded)
		if err != nil || metadata.SignatureAlgorithm == x509.UnknownSignatureAlgorithm ||
			!bytes.Equal(metadata.RawTBSRevocationList, result.tbs) {
			return pathSignedCRL{}, ErrChain
		}
		result.classicalAlgorithm = metadata.SignatureAlgorithm
	}
	result.extensions, result.entries, err = parseCRLFields(result.tbs)
	if err != nil {
		return pathSignedCRL{}, ErrChain
	}
	return pathSignedCRL{der: result}, nil
}

func (list pathSignedCRL) TBS() []byte {
	if list.composite != nil {
		return list.composite.TBS()
	}
	if list.der != nil {
		return bytes.Clone(list.der.tbs)
	}
	return nil
}

func (list pathSignedCRL) Extensions() []DERExtension {
	if list.composite != nil {
		return list.composite.Extensions()
	}
	if list.der != nil {
		return copyExtensions(list.der.extensions)
	}
	return nil
}

func (list pathSignedCRL) RevokedEntries() []DERRevokedEntry {
	if list.composite != nil {
		return list.composite.RevokedEntries()
	}
	if list.der != nil {
		return copyRevokedEntries(list.der.entries)
	}
	return nil
}

func (list pathSignedCRL) Profile() Profile {
	if list.composite != nil {
		return list.composite.Profile()
	}
	return 0
}

func (list pathSignedCRL) VerifySignature(issuer *PublicKey) error {
	if list.composite == nil || issuer == nil ||
		list.composite.VerifySignature(issuer) != nil {
		return ErrChain
	}
	return nil
}

func (list pathSignedCRL) verifySignature(issuer pathSignedCertificate) error {
	if list.composite != nil {
		key, _ := issuer.subjectKey.(*PublicKey)
		if issuer.composite != nil {
			key = issuer.composite.SubjectPublicKey()
		}
		if key == nil || list.composite.VerifySignature(key) != nil {
			return ErrChain
		}
		return nil
	}
	if list.der == nil {
		return ErrChain
	}
	if list.der.slhProfile != (slhdsa.Profile{}) {
		key, ok := issuer.subjectKey.(*slhdsa.PublicKey)
		if !ok || slhdsa.Verify(key, list.der.slhProfile,
			list.der.tbs, list.der.signature) != nil {
			return ErrChain
		}
		return nil
	}
	issuerMetadata := issuer.x509SignatureIssuer()
	if issuerMetadata == nil ||
		issuerMetadata.CheckSignature(list.der.classicalAlgorithm,
			list.der.tbs, list.der.signature) != nil {
		return ErrChain
	}
	return nil
}
