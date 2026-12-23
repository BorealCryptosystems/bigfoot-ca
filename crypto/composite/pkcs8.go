package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/brainpool"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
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
	spec, err := key.profile.spec()
	if err != nil {
		return nil, err
	}
	if key.pq.PublicKey().Parameters() != spec.parameters {
		return nil, ErrKey
	}
	seed := key.pq.Bytes()
	defer clear(seed)
	if len(seed) != mldsa.PrivateKeySize {
		return nil, ErrKey
	}
	traditional, err := spec.marshalTraditionalPrivate(key.traditional)
	if err != nil {
		return nil, err
	}
	defer clear(traditional)
	algorithm, err := algorithmDER(key.profile)
	if err != nil {
		return nil, err
	}
	version := []byte{0x02, 0x01, 0}
	private := make([]byte, 0, len(seed)+len(traditional))
	private = append(private, seed...)
	private = append(private, traditional...)
	defer clear(private)
	octets := wrapDER(0x04, private)
	defer clear(octets)
	der, err := sequence(version, algorithm, octets)
	if err != nil || validateDER(der, limits) != nil {
		clear(der)
		return nil, ErrDER
	}
	return der, nil
}

func (s profileSpec) marshalTraditionalPrivate(raw crypto.PrivateKey) ([]byte, error) {
	switch k := raw.(type) {
	case ed25519.PrivateKey:
		if s.kind == tradEd25519 && len(k) == ed25519.PrivateKeySize {
			return k.Seed(), nil
		}
	case ed448.PrivateKey:
		if s.kind == tradEd448 && len(k) == ed448.PrivateKeySize {
			return k.Seed(), nil
		}
	case *rsa.PrivateKey:
		if k != nil && s.validRSA(&k.PublicKey) && len(k.Primes) == 2 && k.Validate() == nil {
			return x509.MarshalPKCS1PrivateKey(k), nil
		}
	case *ecdsa.PrivateKey:
		if k == nil || s.kind != tradECDSA || k.Curve != s.curve() || k.X == nil || k.Y == nil {
			return nil, ErrKey
		}
		scalar, err := k.Bytes()
		if err != nil {
			return nil, ErrKey
		}
		defer clear(scalar)
		parsed, err := ecdsa.ParseRawPrivateKey(s.curve(), scalar)
		if err != nil || !k.PublicKey.Equal(&parsed.PublicKey) {
			return nil, ErrKey
		}
		return s.marshalECScalar(scalar)
	case *brainpool.PrivateKey:
		if s.kind == tradBrainpool && k != nil {
			scalar := k.Bytes()
			defer clear(scalar)
			return s.marshalECScalar(scalar)
		}
	}
	return nil, ErrKey
}

func (s profileSpec) curveOID() asn1.ObjectIdentifier {
	if s.kind == tradBrainpool {
		if s.bits == 256 {
			return asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
		}
		if s.bits == 384 {
			return asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 11}
		}
	}
	if s.kind == tradECDSA {
		switch s.bits {
		case 256:
			return asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
		case 384:
			return asn1.ObjectIdentifier{1, 3, 132, 0, 34}
		case 521:
			return asn1.ObjectIdentifier{1, 3, 132, 0, 35}
		}
	}
	return nil
}

func (s profileSpec) marshalECScalar(scalar []byte) ([]byte, error) {
	if len(scalar) != (s.bits+7)/8 {
		return nil, ErrKey
	}
	curve, err := asn1.Marshal(s.curveOID())
	if err != nil {
		return nil, err
	}
	secret := wrapDER(0x04, scalar)
	defer clear(secret)
	return sequence([]byte{0x02, 0x01, 1}, secret, wrapDER(0xa0, curve))
}

// ParsePKCS8PrivateKey accepts RFC 5958 versions 0 and 1. Attributes are
// unsupported. A supplied public key must equal the derived pair exactly.
func ParsePKCS8PrivateKey(der []byte, limits DERLimits) (*PrivateKey, error) {
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if err := validateDER(der, limits); err != nil {
		return nil, ErrDER
	}
	parts, err := splitSequence(der)
	if err != nil || len(parts) < 3 || len(parts) > 4 ||
		!bytes.Equal(parts[0].full, []byte{0x02, 0x01, byte(len(parts) - 3)}) ||
		parts[1].tag != 0x30 || parts[2].tag != 0x04 {
		return nil, ErrDER
	}
	profile, err := parseAlgorithm(parts[1].full)
	if err != nil {
		return nil, err
	}
	spec, err := profile.spec()
	if err != nil {
		return nil, err
	}
	if !profile.Available() {
		return nil, brainpool.ErrUnavailable
	}
	private := parts[2].value
	if len(private) <= mldsa.PrivateKeySize {
		return nil, ErrDER
	}
	traditional, err := spec.parseTraditionalPrivate(private[mldsa.PrivateKeySize:], limits)
	if err != nil {
		return nil, ErrDER
	}
	accepted := false
	defer func() {
		if !accepted {
			clearTraditional(traditional)
		}
	}()
	pq, err := mldsa.NewPrivateKey(spec.parameters, private[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, ErrKey
	}
	key := &PrivateKey{profile: profile, pq: pq, traditional: traditional}
	if len(parts) == 4 {
		if parts[3].tag != 0x81 || len(parts[3].value) < 2 || parts[3].value[0] != 0 {
			return nil, ErrDER
		}
		public, err := key.PublicKey()
		if err != nil || !bytes.Equal(parts[3].value[1:], public.Bytes()) {
			return nil, ErrKey
		}
	}
	accepted = true
	return key, nil
}

func (s profileSpec) parseTraditionalPrivate(raw []byte, limits DERLimits) (crypto.PrivateKey, error) {
	switch s.kind {
	case tradEd25519:
		if len(raw) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(raw), nil
		}
	case tradEd448:
		if len(raw) == ed448.SeedSize {
			return ed448.NewKeyFromSeed(raw), nil
		}
	case tradPSS, tradPKCS15:
		return s.parseRSAPrivate(raw, limits)
	case tradECDSA, tradBrainpool:
		if len(raw) > 128 || validateDER(raw, limits) != nil {
			return nil, ErrDER
		}
		parts, err := splitSequence(raw)
		if err != nil || len(parts) != 3 || !bytes.Equal(parts[0].full, []byte{0x02, 0x01, 0x01}) ||
			parts[1].tag != 0x04 || len(parts[1].value) != (s.bits+7)/8 || parts[2].tag != 0xa0 {
			return nil, ErrDER
		}
		oid, err := asn1.Marshal(s.curveOID())
		if err != nil || !bytes.Equal(parts[2].value, oid) {
			return nil, ErrDER
		}
		if s.kind == tradBrainpool {
			return brainpool.ParsePrivateKey(s.bits, parts[1].value)
		}
		return ecdsa.ParseRawPrivateKey(s.curve(), parts[1].value)
	}
	return nil, ErrDER
}

func (s profileSpec) parseRSAPrivate(raw []byte, limits DERLimits) (*rsa.PrivateKey, error) {
	// Bound every field before the PKCS#1 parser validates the CRT values.
	// Version zero, two primes and exponent 65537 are the only accepted form.
	if len(raw) > 5*s.bits/8 || validateDER(raw, limits) != nil {
		return nil, ErrDER
	}
	fields, err := splitSequence(raw)
	if err != nil || len(fields) != 9 || !bytes.Equal(fields[0].full, []byte{2, 1, 0}) ||
		!bytes.Equal(fields[2].full, []byte{2, 3, 1, 0, 1}) ||
		len(fields[1].value) != s.bits/8+1 {
		return nil, ErrDER
	}
	for i, field := range fields {
		maxBytes := s.bits/8 + 1
		if i >= 4 {
			maxBytes = s.bits/16 + 1
		}
		if field.tag != 2 || len(field.value) > maxBytes || len(field.value) == 0 || field.value[0]&0x80 != 0 {
			return nil, ErrDER
		}
	}
	key, err := x509.ParsePKCS1PrivateKey(raw)
	if err != nil || !s.validRSA(&key.PublicKey) || len(key.Primes) != 2 {
		return nil, ErrDER
	}
	canonical := x509.MarshalPKCS1PrivateKey(key)
	defer clear(canonical)
	if !bytes.Equal(raw, canonical) {
		return nil, ErrDER
	}
	return key, nil
}
