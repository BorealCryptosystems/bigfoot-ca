//go:build go1.27

package mldsa

import (
	"crypto"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/sha3"
)

// ExpandedPrivateKey holds an RFC 9881 ML-DSA private key for which the seed
// is unavailable. Its Public method returns the Go standard library key type.
type ExpandedPrivateKey struct {
	inner  crypto.Signer
	public *PublicKey
	params Parameters
}

// NewExpandedPrivateKey imports the expanded form for one ML-DSA parameter set.
// It checks the private coefficients, recomputes the public and low bits, and
// verifies a signature before returning a signer.
func NewExpandedPrivateKey(params Parameters, encoded []byte) (*ExpandedPrivateKey, error) {
	if !validLeqEtaEncoding(params, encoded) {
		return nil, errors.New("invalid expanded ML-DSA secret coefficients")
	}
	var inner crypto.Signer
	var publicBytes []byte
	switch params.String() {
	case "ML-DSA-44":
		key := new(mldsa44.PrivateKey)
		if err := key.UnmarshalBinary(encoded); err != nil {
			return nil, errors.New("invalid expanded ML-DSA key")
		}
		inner = key
		publicBytes = key.Public().(*mldsa44.PublicKey).Bytes()
	case "ML-DSA-65":
		key := new(mldsa65.PrivateKey)
		if err := key.UnmarshalBinary(encoded); err != nil {
			return nil, errors.New("invalid expanded ML-DSA key")
		}
		inner = key
		publicBytes = key.Public().(*mldsa65.PublicKey).Bytes()
	case "ML-DSA-87":
		key := new(mldsa87.PrivateKey)
		if err := key.UnmarshalBinary(encoded); err != nil {
			return nil, errors.New("invalid expanded ML-DSA key")
		}
		inner = key
		publicBytes = key.Public().(*mldsa87.PublicKey).Bytes()
	default:
		return nil, errors.New("unsupported ML-DSA parameter set")
	}
	public, err := NewPublicKey(params, publicBytes)
	if err != nil {
		return nil, errors.New("invalid expanded ML-DSA public key")
	}
	key := &ExpandedPrivateKey{inner: inner, public: public, params: params}
	if subtle.ConstantTimeCompare(key.expandedBytes(), encoded) != 1 {
		return nil, errors.New("noncanonical expanded ML-DSA key")
	}
	// CIRCL stores tr at bytes 64..127 in all three ML-DSA private-key formats.
	// FIPS 204 defines tr as SHAKE256-512 of the encoded public key.
	var expectedTR [64]byte
	shake := sha3.NewShake256()
	_, _ = shake.Write(publicBytes)
	_, _ = shake.Read(expectedTR[:])
	if subtle.ConstantTimeCompare(encoded[64:128], expectedTR[:]) != 1 {
		return nil, errors.New("inconsistent expanded ML-DSA public-key hash")
	}
	if !expandedKeyConsistent(params, encoded, publicBytes) {
		return nil, errors.New("inconsistent expanded ML-DSA key")
	}
	message := []byte("bigfoot-ca ML-DSA expanded key import check")
	signature, err := key.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || Verify(public, message, signature, nil) != nil {
		return nil, errors.New("expanded ML-DSA key failed signature check")
	}
	return key, nil
}

// FIPS 204 packs each s1 and s2 coefficient as eta minus the coefficient.
// CIRCL's UnmarshalBinary decodes these fields without checking their range.
func validLeqEtaEncoding(params Parameters, encoded []byte) bool {
	var bits, maxValue, polynomials int
	switch params.String() {
	case "ML-DSA-44":
		bits, maxValue, polynomials = 3, 4, 8
	case "ML-DSA-65":
		bits, maxValue, polynomials = 4, 8, 11
	case "ML-DSA-87":
		bits, maxValue, polynomials = 3, 4, 15
	default:
		return false
	}
	const prefix = 32 + 32 + 64 // rho, K, tr
	coefficients := polynomials * 256
	packedBytes := coefficients * bits / 8
	if len(encoded) < prefix+packedBytes {
		return false
	}
	mask := uint16((1 << bits) - 1)
	for i := range coefficients {
		bitOffset := i * bits
		position := prefix + bitOffset/8
		shift := bitOffset % 8
		word := uint16(encoded[position])
		if shift+bits > 8 {
			word |= uint16(encoded[position+1]) << 8
		}
		if int((word>>shift)&mask) > maxValue {
			return false
		}
	}
	return true
}

// Public returns the standard Go ML-DSA public key corresponding to this key.
func (key *ExpandedPrivateKey) Public() crypto.PublicKey {
	return key.public
}

// Sign signs an unhashed message using the imported expanded key. It refuses
// to return a signature that does not verify against the derived public key.
func (key *ExpandedPrivateKey) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil {
		if opts.HashFunc() != 0 {
			return nil, errors.New("ML-DSA signs unhashed messages")
		}
		if mlOpts, ok := opts.(*Options); ok && mlOpts != nil && mlOpts.Context != "" {
			return nil, errors.New("expanded ML-DSA keys do not support a signing context")
		}
	}
	signature, err := key.inner.Sign(random, message, opts)
	if err != nil {
		return nil, err
	}
	if Verify(key.public, message, signature, nil) != nil {
		return nil, errors.New("expanded ML-DSA key produced an invalid signature")
	}
	return signature, nil
}

// Equal compares two imported expanded private keys without exposing bytes.
func (key *ExpandedPrivateKey) Equal(other crypto.PrivateKey) bool {
	that, ok := other.(*ExpandedPrivateKey)
	if !ok || key.params.String() != that.params.String() {
		return false
	}
	return subtle.ConstantTimeCompare(key.expandedBytes(), that.expandedBytes()) == 1
}

// MarshalPKCS8 returns the RFC 9881 expandedKey representation. The seed
// cannot be recreated from an expanded private key.
func (key *ExpandedPrivateKey) MarshalPKCS8() ([]byte, error) {
	var oid asn1.ObjectIdentifier
	switch key.params.String() {
	case "ML-DSA-44":
		oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	case "ML-DSA-65":
		oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	case "ML-DSA-87":
		oid = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	default:
		return nil, errors.New("unsupported ML-DSA parameter set")
	}
	choice, err := asn1.Marshal(key.expandedBytes())
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid}, PrivateKey: choice})
}

func (key *ExpandedPrivateKey) expandedBytes() []byte {
	switch inner := key.inner.(type) {
	case *mldsa44.PrivateKey:
		return inner.Bytes()
	case *mldsa65.PrivateKey:
		return inner.Bytes()
	case *mldsa87.PrivateKey:
		return inner.Bytes()
	default:
		return nil
	}
}
