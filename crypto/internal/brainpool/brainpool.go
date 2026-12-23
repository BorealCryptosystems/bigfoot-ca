// Package brainpool provides the two RFC 5639 groups used for composite
// signatures and key encapsulation. Secret scalar operations require OpenSSL
// 3 EVP. No generic elliptic.Curve arithmetic is used with private keys.
package brainpool

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"sync"
)

// ErrUnavailable means this binary was built without the software provider.
var ErrUnavailable = errors.New("Brainpool requires OpenSSL 3 support")
var errKey = errors.New("invalid Brainpool key or provider failure")

type PublicKey struct {
	bits  int
	point []byte
}

type PrivateKey struct {
	mu     sync.RWMutex
	public *PublicKey
	scalar []byte
}

func curveOID(bits int) asn1.ObjectIdentifier {
	switch bits {
	case 256:
		return asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
	case 384:
		return asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 11}
	}
	return nil
}

// GenerateKey returns a fresh private key for brainpoolP256r1 or brainpoolP384r1.
func GenerateKey(bits int) (*PrivateKey, error) {
	if curveOID(bits) == nil {
		return nil, errKey
	}
	if !Available() {
		return nil, ErrUnavailable
	}
	raw := make([]byte, bits/8)
	defer clear(raw)
	if !generate(bits, raw) {
		return nil, errKey
	}
	return ParsePrivateKey(bits, raw)
}

// ParsePrivateKey imports a fixed-width big-endian scalar. The public key
// is derived and checked by EVP before the new key becomes usable.
func ParsePrivateKey(bits int, raw []byte) (*PrivateKey, error) {
	if curveOID(bits) == nil || len(raw) != bits/8 {
		return nil, errKey
	}
	if !Available() {
		return nil, ErrUnavailable
	}
	der, err := privateDER(bits, raw)
	if err != nil {
		return nil, errKey
	}
	defer clear(der)
	point := make([]byte, 1+bits/4)
	if !derivePublic(bits, der, point) || point[0] != 4 {
		return nil, errKey
	}
	return &PrivateKey{
		scalar: bytes.Clone(raw),
		public: &PublicKey{bits: bits, point: point},
	}, nil
}

func privateDER(bits int, raw []byte) ([]byte, error) {
	return asn1.Marshal(struct {
		Version int
		Scalar  []byte
		Curve   asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	}{1, raw, curveOID(bits)})
}

// ParsePublicKey accepts canonical uncompressed points of the specified
// group. OpenSSL validates the point and its group membership.
func ParsePublicKey(bits int, raw []byte) (*PublicKey, error) {
	if curveOID(bits) == nil || len(raw) != 1+bits/4 || raw[0] != 4 {
		return nil, errKey
	}
	if !Available() {
		return nil, ErrUnavailable
	}
	if !checkPoint(bits, raw) {
		return nil, errKey
	}
	return &PublicKey{bits: bits, point: bytes.Clone(raw)}, nil
}

func (k *PrivateKey) PublicKey() *PublicKey {
	if k == nil {
		return nil
	}
	return k.public
}

// Bytes returns a new copy of the scalar. Callers own its lifetime.
func (k *PrivateKey) Bytes() []byte {
	if k == nil {
		return nil
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return bytes.Clone(k.scalar)
}

// Destroy clears the scalar owned by this object. This cannot erase copies
// made by callers, Go's runtime or the provider.
func (k *PrivateKey) Destroy() {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.scalar)
	k.scalar = nil
}

func (k *PublicKey) Bytes() []byte {
	if k == nil {
		return nil
	}
	return bytes.Clone(k.point)
}

func (k *PrivateKey) encoded() ([]byte, error) {
	if k == nil || k.public == nil {
		return nil, errKey
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if len(k.scalar) == 0 {
		return nil, errKey
	}
	return privateDER(k.public.bits, k.scalar)
}

// ECDH returns the fixed-width shared X coordinate. The caller must apply
// the protocol's KDF and clear the returned buffer after use.
func (k *PrivateKey) ECDH(peer *PublicKey) ([]byte, error) {
	if k == nil || k.public == nil || peer == nil || k.public.bits != peer.bits || len(peer.point) == 0 {
		return nil, errKey
	}
	der, err := k.encoded()
	if err != nil {
		return nil, errKey
	}
	defer clear(der)
	out := make([]byte, peer.bits/8)
	if !agree(peer.bits, der, peer.point, out) {
		clear(out)
		return nil, errKey
	}
	return out, nil
}

// SignASN1 signs a SHA-256 or SHA-384 digest matching the curve size.
func (k *PrivateKey) SignASN1(digest []byte) ([]byte, error) {
	if k == nil || k.public == nil || len(digest) != k.public.bits/8 {
		return nil, errKey
	}
	der, err := k.encoded()
	if err != nil {
		return nil, errKey
	}
	defer clear(der)
	sig := make([]byte, 2*len(digest)+8)
	n := sign(k.public.bits, der, digest, sig)
	if n <= 0 || n > len(sig) {
		return nil, errKey
	}
	return sig[:n], nil
}

// VerifyASN1 checks a DER ECDSA signature over the supplied digest.
func (k *PublicKey) VerifyASN1(digest, sig []byte) bool {
	return k != nil && len(k.point) != 0 && len(digest) == k.bits/8 && len(sig) >= 8 &&
		len(sig) <= 2*len(digest)+8 && verify(k.bits, k.point, digest, sig)
}
