// Package composite implements the three Composite ML-DSA profiles selected
// for bigfoot-ca. It also encodes and decodes the related PKIX DER structures.
package composite

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// Profile identifies a complete composite algorithm, including both
// components and their signature parameters. The zero value is invalid.
type Profile uint8

const (
	MLDSA44Ed25519 Profile = 39
	MLDSA65P256    Profile = 45
	MLDSA87P384    Profile = 49
)

var ErrProfile = errors.New("unsupported composite signature profile")

const prefix = "CompositeAlgorithmSignatures2025"

type profileSpec struct {
	label      string
	parameters mldsa.Parameters
	publicSize int
	sigSize    int
	curveBytes int
}

func (p Profile) spec() (profileSpec, error) {
	switch p {
	case MLDSA44Ed25519:
		return profileSpec{
			label:      "COMPSIG-MLDSA44-Ed25519-SHA512",
			parameters: mldsa.MLDSA44(),
			publicSize: mldsa.MLDSA44PublicKeySize,
			sigSize:    mldsa.MLDSA44SignatureSize,
		}, nil
	case MLDSA65P256:
		return profileSpec{
			label:      "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
			parameters: mldsa.MLDSA65(),
			publicSize: mldsa.MLDSA65PublicKeySize,
			sigSize:    mldsa.MLDSA65SignatureSize,
			curveBytes: 32,
		}, nil
	case MLDSA87P384:
		return profileSpec{
			label:      "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
			parameters: mldsa.MLDSA87(),
			publicSize: mldsa.MLDSA87PublicKeySize,
			sigSize:    mldsa.MLDSA87SignatureSize,
			curveBytes: 48,
		}, nil
	default:
		return profileSpec{}, ErrProfile
	}
}

// OID returns the RFC 10073 algorithm identifier. The returned slice is new
// and can be modified by the caller. Parameters must be absent in DER.
func (p Profile) OID() (asn1.ObjectIdentifier, error) {
	if _, err := p.spec(); err != nil {
		return nil, err
	}
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, int(p)}, nil
}

// ProfileFromOID accepts only the three profiles supported by this package.
func ProfileFromOID(oid asn1.ObjectIdentifier) (Profile, error) {
	for _, p := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		candidate, _ := p.OID()
		if oid.Equal(candidate) {
			return p, nil
		}
	}
	return 0, ErrProfile
}

// IsRFC10073OID identifies every algorithm registered by RFC 10073, even
// when this package does not implement that profile. It must not classify
// other algorithms under the shared PKIX algorithm arc as composite.
func IsRFC10073OID(oid asn1.ObjectIdentifier) bool {
	return len(oid) == 9 && oid[0] == 1 && oid[1] == 3 &&
		oid[2] == 6 && oid[3] == 1 && oid[4] == 5 &&
		oid[5] == 5 && oid[6] == 7 && oid[7] == 6 &&
		oid[8] >= 37 && oid[8] <= 54
}

// HasRFC10073CertificateSignature detects an RFC 10073 signature in an
// already parsed X.509 certificate, including profiles this package refuses.
func HasRFC10073CertificateSignature(raw []byte) bool {
	var certificate struct {
		TBS       asn1.RawValue
		Signature pkix.AlgorithmIdentifier
		Value     asn1.BitString
	}
	rest, err := asn1.Unmarshal(raw, &certificate)
	return err == nil && len(rest) == 0 &&
		IsRFC10073OID(certificate.Signature.Algorithm)
}

// Name is the RFC 10073 algorithm identifier name.
func (p Profile) Name() (string, error) {
	switch p {
	case MLDSA44Ed25519:
		return "id-MLDSA44-Ed25519-SHA512", nil
	case MLDSA65P256:
		return "id-MLDSA65-ECDSA-P256-SHA512", nil
	case MLDSA87P384:
		return "id-MLDSA87-ECDSA-P384-SHA512", nil
	default:
		return "", ErrProfile
	}
}

// ProfileFromName selects only the three RFC 10073 profiles supported by
// this fork. Configuration and CLI inputs must match one name exactly.
func ProfileFromName(name string) (Profile, error) {
	switch name {
	case "id-MLDSA44-Ed25519-SHA512":
		return MLDSA44Ed25519, nil
	case "id-MLDSA65-ECDSA-P256-SHA512":
		return MLDSA65P256, nil
	case "id-MLDSA87-ECDSA-P384-SHA512":
		return MLDSA87P384, nil
	default:
		return 0, ErrProfile
	}
}
