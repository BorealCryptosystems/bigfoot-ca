package composite

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
	"github.com/cloudflare/circl/ecc/goldilocks"
	"github.com/cloudflare/circl/sign/ed448"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/brainpool"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var (
	ErrKey       = errors.New("invalid composite public key")
	ErrSignature = errors.New("invalid composite signature")
	ErrContext   = errors.New("composite application context exceeds 255 bytes")
)

// PrivateKey owns independently generated component keys. Components are
// never imported or exported individually through the public API.
type PrivateKey struct {
	profile     Profile
	pq          *mldsa.PrivateKey
	traditional crypto.PrivateKey
}

// Destroy invalidates a private pair after its last use. Callers must
// exclude concurrent use. Only directly owned scalar and seed buffers can
// be cleared. There is no erasure guarantee for library or runtime copies.
func (key *PrivateKey) Destroy() {
	if key != nil {
		clearTraditional(key.traditional)
		key.traditional = nil
		key.pq = nil
	}
}

func clearTraditional(key crypto.PrivateKey) {
	switch k := key.(type) {
	case *brainpool.PrivateKey:
		k.Destroy()
	case ed25519.PrivateKey:
		clear(k)
	case ed448.PrivateKey:
		clear(k)
	}
}

// PublicKey is a profile-bound verification key. Bytes returns the RFC
// 10073 raw concatenation. The DER functions wrap it for PKIX use.
type PublicKey struct {
	profile     Profile
	pq          *mldsa.PublicKey
	traditional crypto.PublicKey
	encoded     []byte
}

// Replaces verifies that a replacement retains the same profile but
// changes both public components. An invalid or absent key never qualifies.
func (key *PublicKey) Replaces(previous *PublicKey) bool {
	if key == nil || previous == nil || key.profile != previous.profile {
		return false
	}
	spec, err := key.profile.spec()
	if err != nil || len(key.encoded) <= spec.publicSize || len(previous.encoded) <= spec.publicSize {
		return false
	}
	return !bytes.Equal(key.encoded[:spec.publicSize], previous.encoded[:spec.publicSize]) &&
		!bytes.Equal(key.encoded[spec.publicSize:], previous.encoded[spec.publicSize:])
}

// Generate creates both component keys for one profile. It returns no key
// if either generation fails.
func Generate(profile Profile) (*PrivateKey, error) {
	spec, err := profile.spec()
	if err != nil {
		return nil, err
	}
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if !profile.Available() {
		return nil, brainpool.ErrUnavailable
	}
	pq, err := mldsa.GenerateKey(spec.parameters)
	if err != nil {
		return nil, fmt.Errorf("generate composite ML-DSA key: %w", err)
	}
	key := &PrivateKey{profile: profile, pq: pq}
	switch spec.kind {
	case tradEd25519:
		_, key.traditional, err = ed25519.GenerateKey(rand.Reader)
	case tradEd448:
		_, key.traditional, err = ed448.GenerateKey(rand.Reader)
	case tradECDSA:
		key.traditional, err = ecdsa.GenerateKey(spec.curve(), rand.Reader)
	case tradBrainpool:
		key.traditional, err = brainpool.GenerateKey(spec.bits)
	case tradPSS, tradPKCS15:
		key.traditional, err = rsa.GenerateKey(rand.Reader, spec.bits)
	default:
		return nil, ErrProfile
	}
	if err != nil {
		return nil, fmt.Errorf("generate composite traditional key: %w", err)
	}
	return key, nil
}

// Profile returns the complete algorithm selected when the key was created.
func (key *PrivateKey) Profile() Profile {
	if key == nil {
		return 0
	}
	return key.profile
}

// PublicKey returns a separate immutable verification key.
func (key *PrivateKey) PublicKey() (*PublicKey, error) {
	if key == nil || key.pq == nil {
		return nil, ErrKey
	}
	spec, err := key.profile.spec()
	if err != nil {
		return nil, err
	}
	pq := key.pq.PublicKey()
	if pq.Parameters() != spec.parameters {
		return nil, ErrKey
	}
	var raw []byte
	switch k := key.traditional.(type) {
	case ed25519.PrivateKey:
		if spec.kind != tradEd25519 || len(k) != ed25519.PrivateKeySize {
			return nil, ErrKey
		}
		raw = k.Public().(ed25519.PublicKey)
	case ed448.PrivateKey:
		if spec.kind != tradEd448 || len(k) != ed448.PrivateKeySize {
			return nil, ErrKey
		}
		raw = k.Public().(ed448.PublicKey)
	case *ecdsa.PrivateKey:
		if k == nil || spec.kind != tradECDSA || k.Curve != spec.curve() {
			return nil, ErrKey
		}
		raw, err = k.PublicKey.Bytes()
	case *brainpool.PrivateKey:
		if k == nil || spec.kind != tradBrainpool {
			return nil, ErrKey
		}
		raw = k.PublicKey().Bytes()
	case *rsa.PrivateKey:
		if k == nil || !spec.validRSA(&k.PublicKey) {
			return nil, ErrKey
		}
		raw = x509.MarshalPKCS1PublicKey(&k.PublicKey)
	default:
		return nil, ErrKey
	}
	if err != nil {
		return nil, ErrKey
	}
	encoded := append(bytes.Clone(pq.Bytes()), raw...)
	return ParsePublicKey(key.profile, encoded)
}

// RFC 10073 section 6 permits implementations restricted to exponent 65537.
func (s profileSpec) validRSA(public *rsa.PublicKey) bool {
	return (s.kind == tradPSS || s.kind == tradPKCS15) && public != nil && public.N != nil &&
		public.E == 65537 && public.N.Sign() > 0 && public.N.BitLen() == s.bits && public.N.Bit(0) == 1
}

// ParsePublicKey validates the exact raw component encoding for a profile.
func ParsePublicKey(profile Profile, encoded []byte) (*PublicKey, error) {
	spec, err := profile.spec()
	if err != nil {
		return nil, err
	}
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	if !profile.Available() {
		return nil, brainpool.ErrUnavailable
	}
	if len(encoded) <= spec.publicSize {
		return nil, ErrKey
	}
	raw := encoded[spec.publicSize:]
	var key crypto.PublicKey
	switch spec.kind {
	case tradEd25519:
		if len(raw) != ed25519.PublicKeySize {
			return nil, ErrKey
		}
		point, err := new(edwards25519.Point).SetBytes(raw)
		if err != nil || !bytes.Equal(point.Bytes(), raw) ||
			new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
			return nil, ErrKey
		}
		key = ed25519.PublicKey(bytes.Clone(raw))
	case tradEd448:
		if len(raw) != ed448.PublicKeySize {
			return nil, ErrKey
		}
		point, err := goldilocks.FromBytes(raw)
		if err != nil {
			return nil, ErrKey
		}
		canonical, err := point.MarshalBinary()
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, ErrKey
		}
		// The Ed448 cofactor is four.
		point.Double()
		point.Double()
		if point.IsIdentity() {
			return nil, ErrKey
		}
		key = ed448.PublicKey(bytes.Clone(raw))
	case tradECDSA:
		key, err = ecdsa.ParseUncompressedPublicKey(spec.curve(), raw)
	case tradBrainpool:
		key, err = brainpool.ParsePublicKey(spec.bits, raw)
	case tradPSS, tradPKCS15:
		// Positive full-size modulus and the mandated exponent fix both TLVs.
		if len(raw) != derTLVSize(derTLVSize(spec.bits/8+1)+derTLVSize(3)) {
			return nil, ErrKey
		}
		pub, err := x509.ParsePKCS1PublicKey(raw)
		if err != nil || !spec.validRSA(pub) || !bytes.Equal(raw, x509.MarshalPKCS1PublicKey(pub)) {
			return nil, ErrKey
		}
		key = pub
	default:
		return nil, ErrProfile
	}
	if err != nil {
		return nil, ErrKey
	}
	pq, err := mldsa.NewPublicKey(spec.parameters, encoded[:spec.publicSize])
	if err != nil {
		return nil, ErrKey
	}
	return &PublicKey{
		profile:     profile,
		pq:          pq,
		traditional: key,
		encoded:     bytes.Clone(encoded),
	}, nil
}

func (key *PublicKey) Profile() Profile {
	if key == nil {
		return 0
	}
	return key.profile
}

func (key *PublicKey) Bytes() []byte {
	if key == nil {
		return nil
	}
	return bytes.Clone(key.encoded)
}

func representative(spec profileSpec, message, context []byte) ([]byte, error) {
	if len(context) > 255 {
		return nil, ErrContext
	}
	var digest []byte
	switch {
	case spec.kind == tradEd448:
		digest = sha3.SumSHAKE256(message, 64)
	case spec.parameters == mldsa.MLDSA44() && spec.kind != tradEd25519:
		h := sha256.Sum256(message)
		digest = h[:]
	default:
		h := sha512.Sum512(message)
		digest = h[:]
	}
	out := make([]byte, 0, len(prefix)+len(spec.label)+1+len(context)+len(digest))
	out = append(out, prefix...)
	out = append(out, spec.label...)
	out = append(out, byte(len(context)))
	out = append(out, context...)
	out = append(out, digest...)
	return out, nil
}

func (s profileSpec) traditionalDigest(rep []byte) []byte {
	if s.hash == 0 {
		return rep
	}
	h := s.hash.New()
	h.Write(rep)
	return h.Sum(nil)
}

func (s profileSpec) pssOptions() *rsa.PSSOptions {
	// RFC 10073 section 6.1 fixes both MGF1 and salt length.
	return &rsa.PSSOptions{SaltLength: s.hash.Size(), Hash: s.hash}
}

// Sign signs the same representative with both components. The application
// context is distinct from the fixed label supplied to ML-DSA.
func (key *PrivateKey) Sign(message, context []byte) ([]byte, error) {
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
	rep, err := representative(spec, message, context)
	if err != nil {
		return nil, err
	}
	public, err := key.PublicKey()
	if err != nil {
		return nil, err
	}
	pq, err := key.pq.Sign(rand.Reader, rep, &mldsa.Options{Context: spec.label})
	if err != nil || len(pq) != spec.sigSize {
		return nil, ErrSignature
	}
	digest := spec.traditionalDigest(rep)
	var traditional []byte
	switch k := key.traditional.(type) {
	case ed25519.PrivateKey:
		traditional = ed25519.Sign(k, rep)
	case ed448.PrivateKey:
		traditional = ed448.Sign(k, rep, "")
	case *ecdsa.PrivateKey:
		traditional, err = ecdsa.SignASN1(rand.Reader, k, digest)
	case *brainpool.PrivateKey:
		traditional, err = k.SignASN1(digest)
	case *rsa.PrivateKey:
		if spec.kind == tradPSS {
			traditional, err = rsa.SignPSS(rand.Reader, k, spec.hash, digest, spec.pssOptions())
		} else {
			traditional, err = rsa.SignPKCS1v15(rand.Reader, k, spec.hash, digest)
		}
	default:
		return nil, ErrKey
	}
	if err != nil || len(traditional) == 0 {
		return nil, ErrSignature
	}
	sig := append(pq, traditional...)
	if err := Verify(public, message, sig, context); err != nil {
		return nil, ErrSignature
	}
	return sig, nil
}

// Verify accepts only signatures in which both components cover the same
// message, context and profile. Invalid signatures share one public error.
func Verify(key *PublicKey, message, signature, context []byte) error {
	if !mldsa.Supported {
		return capability.ToolchainUnavailable()
	}
	if key == nil || key.pq == nil {
		return ErrKey
	}
	spec, err := key.profile.spec()
	if err != nil {
		return err
	}
	rep, err := representative(spec, message, context)
	if err != nil {
		return err
	}
	if key.pq.Parameters() != spec.parameters || validateSignature(key.profile, signature) != nil {
		return ErrSignature
	}
	if err := mldsa.Verify(key.pq, rep, signature[:spec.sigSize], &mldsa.Options{Context: spec.label}); err != nil {
		return ErrSignature
	}
	sig := signature[spec.sigSize:]
	digest := spec.traditionalDigest(rep)
	var valid bool
	switch k := key.traditional.(type) {
	case ed25519.PublicKey:
		valid = spec.kind == tradEd25519 && len(k) == ed25519.PublicKeySize && ed25519.Verify(k, rep, sig)
	case ed448.PublicKey:
		valid = spec.kind == tradEd448 && len(k) == ed448.PublicKeySize && ed448.Verify(k, rep, sig, "")
	case *ecdsa.PublicKey:
		valid = spec.kind == tradECDSA && k != nil && k.Curve == spec.curve() && ecdsa.VerifyASN1(k, digest, sig)
	case *brainpool.PublicKey:
		valid = spec.kind == tradBrainpool && k.VerifyASN1(digest, sig)
	case *rsa.PublicKey:
		if !spec.validRSA(k) {
			return ErrSignature
		}
		if spec.kind == tradPSS {
			valid = rsa.VerifyPSS(k, spec.hash, digest, sig, spec.pssOptions()) == nil
		} else {
			valid = rsa.VerifyPKCS1v15(k, spec.hash, digest, sig) == nil
		}
	}
	if !valid {
		return ErrSignature
	}
	return nil
}
