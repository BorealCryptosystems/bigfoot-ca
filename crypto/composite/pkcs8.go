package composite

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/asn1"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var (
	oidP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidP384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
)

// MarshalPKCS8PrivateKey encodes a complete composite key as RFC 5958
// PrivateKeyInfo (version 0). The returned DER contains secret material.
func MarshalPKCS8PrivateKey(key *PrivateKey, limits DERLimits) ([]byte, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if key == nil || key.pq == nil {
		return nil, ErrKey
	}
	seed := key.pq.Bytes()
	if len(seed) != mldsa.PrivateKeySize {
		return nil, ErrKey
	}
	var traditional []byte
	switch key.profile {
	case MLDSA44Ed25519:
		if len(key.ed25519) != ed25519.PrivateKeySize {
			return nil, ErrKey
		}
		traditional = key.ed25519.Seed()
	case MLDSA65P256, MLDSA87P384:
		var err error
		traditional, err = marshalECPrivate(key)
		if err != nil {
			return nil, err
		}
	default:
		return nil, ErrProfile
	}
	algorithm, err := algorithmDER(key.profile)
	if err != nil {
		return nil, err
	}
	version := []byte{0x02, 0x01, 0x00}
	private := append(append([]byte(nil), seed...), traditional...)
	der, err := sequence(version, algorithm, wrapDER(0x04, private))
	if err != nil || validateDER(der, limits) != nil {
		return nil, ErrDER
	}
	return der, nil
}

func marshalECPrivate(key *PrivateKey) ([]byte, error) {
	if key.ecdsa == nil {
		return nil, ErrKey
	}
	curve := elliptic.P256()
	oid := oidP256
	length := 32
	if key.profile == MLDSA87P384 {
		curve = elliptic.P384()
		oid = oidP384
		length = 48
	}
	if key.ecdsa.Curve != curve || key.ecdsa.X == nil || key.ecdsa.Y == nil {
		return nil, ErrKey
	}
	raw, err := key.ecdsa.Bytes()
	if err != nil || len(raw) != length {
		return nil, ErrKey
	}
	parsed, err := ecdsa.ParseRawPrivateKey(curve, raw)
	if err != nil || !key.ecdsa.PublicKey.Equal(&parsed.PublicKey) {
		return nil, ErrKey
	}
	curveDER, err := asn1.Marshal(oid)
	if err != nil {
		return nil, err
	}
	return sequence([]byte{0x02, 0x01, 0x01}, wrapDER(0x04, raw), wrapDER(0xa0, curveDER))
}

// ParsePKCS8PrivateKey accepts RFC 5958 versions 0 and 1. Attributes are
// deliberately unsupported. When the optional public key exists it must
// exactly match the public key derived from the two private components.
func ParsePKCS8PrivateKey(der []byte, limits DERLimits) (*PrivateKey, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if err := validateDER(der, limits); err != nil {
		return nil, ErrDER
	}
	parts, err := splitSequence(der)
	if err != nil || len(parts) < 3 || len(parts) > 4 || parts[0].tag != 0x02 ||
		parts[1].tag != 0x30 || parts[2].tag != 0x04 {
		return nil, ErrDER
	}
	if !bytes.Equal(parts[0].full, []byte{0x02, 0x01, 0x00}) &&
		!bytes.Equal(parts[0].full, []byte{0x02, 0x01, 0x01}) {
		return nil, ErrDER
	}
	profile, err := parseAlgorithm(parts[1].full)
	if err != nil {
		return nil, err
	}
	private := parts[2].value
	if len(private) < mldsa.PrivateKeySize {
		return nil, ErrDER
	}
	spec, err := profile.spec()
	if err != nil {
		return nil, err
	}
	pq, err := mldsa.NewPrivateKey(spec.parameters, private[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, ErrKey
	}
	key := &PrivateKey{profile: profile, pq: pq}
	traditional := private[mldsa.PrivateKeySize:]
	if profile == MLDSA44Ed25519 {
		if len(traditional) != ed25519.SeedSize {
			return nil, ErrDER
		}
		key.ed25519 = ed25519.NewKeyFromSeed(traditional)
	} else {
		key.ecdsa, err = parseECPrivate(profile, traditional, limits)
		if err != nil {
			return nil, ErrDER
		}
	}
	if len(parts) == 4 {
		if parts[0].value[0] != 1 || parts[3].tag != 0x81 ||
			len(parts[3].value) < 2 || parts[3].value[0] != 0 {
			return nil, ErrDER
		}
		public, err := key.PublicKey()
		if err != nil || !bytes.Equal(parts[3].value[1:], public.Bytes()) {
			return nil, ErrKey
		}
	} else if parts[0].value[0] != 0 {
		return nil, ErrDER
	}
	return key, nil
}

func parseECPrivate(profile Profile, der []byte, limits DERLimits) (*ecdsa.PrivateKey, error) {
	if err := validateDER(der, limits); err != nil {
		return nil, ErrDER
	}
	parts, err := splitSequence(der)
	if err != nil || len(parts) != 3 || !bytes.Equal(parts[0].full, []byte{0x02, 0x01, 0x01}) ||
		parts[1].tag != 0x04 || parts[2].tag != 0xa0 {
		return nil, ErrDER
	}
	curve := elliptic.P256()
	oid := oidP256
	length := 32
	if profile == MLDSA87P384 {
		curve = elliptic.P384()
		oid = oidP384
		length = 48
	}
	if len(parts[1].value) != length {
		return nil, ErrDER
	}
	wantOID, err := asn1.Marshal(oid)
	if err != nil || !bytes.Equal(parts[2].value, wantOID) {
		return nil, ErrDER
	}
	key, err := ecdsa.ParseRawPrivateKey(curve, parts[1].value)
	if err != nil {
		return nil, ErrKey
	}
	return key, nil
}
