package slhdsa

import (
	"bytes"
	"encoding/asn1"
	"errors"

	slhcore "github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/slhcore"
)

// ErrEncoding reports a noncanonical or unsupported RFC 9909 key encoding.
var ErrEncoding = errors.New("slhdsa: invalid RFC 9909 DER encoding")

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type subjectPublicKeyInfo struct {
	Algorithm algorithmIdentifier
	PublicKey asn1.BitString
}

type privateKeyInfo struct {
	Version    int
	Algorithm  algorithmIdentifier
	PrivateKey []byte
}

// MarshalSPKI encodes the raw public key in a SubjectPublicKeyInfo BIT STRING.
// AlgorithmIdentifier parameters are absent, not ASN.1 NULL.
func MarshalSPKI(key *PublicKey) ([]byte, error) {
	if key == nil || !key.profile.valid() {
		return nil, ErrKey
	}
	public := key.key.Bytes()
	if len(public) != key.profile.PublicKeySize() {
		return nil, ErrKey
	}
	oid, _ := key.profile.OID()
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{
			Bytes:     public,
			BitLength: len(public) * 8,
		},
	})
}

// ParseSPKI accepts canonical DER with one known RFC 9909 OID, absent
// AlgorithmIdentifier parameters, and an exact-length raw public key.
func ParseSPKI(der []byte) (*PublicKey, error) {
	if len(der) == 0 || len(der) > 256 {
		return nil, ErrEncoding
	}
	var info subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil || len(rest) != 0 || len(info.Algorithm.Parameters.FullBytes) != 0 {
		return nil, ErrEncoding
	}
	canonical, err := asn1.Marshal(info)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, ErrEncoding
	}
	profile, err := ProfileByOID(info.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	if info.PublicKey.BitLength != profile.PublicKeySize()*8 ||
		len(info.PublicKey.Bytes) != profile.PublicKeySize() {
		return nil, ErrEncoding
	}
	params, err := slhcore.GetParamSet(profile.coreName())
	if err != nil {
		return nil, ErrProfile
	}
	key, err := slhcore.LoadPublicKey(params, info.PublicKey.Bytes)
	if err != nil {
		return nil, ErrEncoding
	}
	return &PublicKey{profile: profile, key: key}, nil
}

// MarshalPKCS8 encodes a raw FIPS 205 private key as PKCS#8 version 0. The
// returned bytes contain a secret and must be handled by the caller.
func MarshalPKCS8(key *PrivateKey) ([]byte, error) {
	if key == nil || !key.profile.valid() {
		return nil, ErrKey
	}
	private := key.key.Bytes()
	defer clear(private) // Best effort; Go cannot guarantee secret erasure.
	if len(private) != key.profile.PrivateKeySize() {
		return nil, ErrKey
	}
	oid, _ := key.profile.OID()
	return asn1.Marshal(privateKeyInfo{
		Version:    0,
		Algorithm:  algorithmIdentifier{Algorithm: oid},
		PrivateKey: private,
	})
}

// ParsePKCS8 refuses noncanonical DER, wrong lengths, unknown algorithms,
// parameters, and private keys whose encoded public component is inconsistent.
func ParsePKCS8(der []byte) (*PrivateKey, error) {
	if len(der) == 0 || len(der) > 512 {
		return nil, ErrEncoding
	}
	var info privateKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	defer clear(info.PrivateKey) // Best effort; the parsed key has its own buffer.
	if err != nil || len(rest) != 0 || info.Version != 0 ||
		len(info.Algorithm.Parameters.FullBytes) != 0 {
		return nil, ErrEncoding
	}
	canonical, err := asn1.Marshal(info)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, ErrEncoding
	}
	profile, err := ProfileByOID(info.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	if len(info.PrivateKey) != profile.PrivateKeySize() {
		return nil, ErrEncoding
	}
	params, err := slhcore.GetParamSet(profile.coreName())
	if err != nil {
		return nil, ErrProfile
	}
	key, err := slhcore.LoadSecretKey(params, info.PrivateKey)
	if err != nil {
		return nil, ErrKey
	}
	return &PrivateKey{profile: profile, key: key}, nil
}
