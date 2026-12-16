package composite

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var (
	ErrKey       = errors.New("invalid composite public key")
	ErrSignature = errors.New("invalid composite signature")
	ErrContext   = errors.New("composite application context exceeds 255 bytes")
)

// PrivateKey owns independently generated component keys. Component keys are
// never exposed by this API or imported from standalone use. Complete
// composite keys can be imported and exported through PKCS#8.
type PrivateKey struct {
	profile Profile
	pq      *mldsa.PrivateKey
	ed25519 ed25519.PrivateKey
	ecdsa   *ecdsa.PrivateKey
}

// PublicKey is an immutable profile-bound verification key. Bytes returns the
// RFC 10073 raw concatenation; the DER functions wrap it for PKIX use.
type PublicKey struct {
	profile Profile
	pq      *mldsa.PublicKey
	ed25519 ed25519.PublicKey
	ecdsa   *ecdsa.PublicKey
	encoded []byte
}

// Generate creates fresh ML-DSA and traditional component keys for one
// profile. It returns no key if either generation fails. Go 1.26 refuses.
func Generate(profile Profile) (*PrivateKey, error) {
	spec, err := profile.spec()
	if err != nil {
		return nil, err
	}
	if !mldsa.Supported {
		return nil, capability.ToolchainUnavailable()
	}
	pq, err := mldsa.GenerateKey(spec.parameters)
	if err != nil {
		return nil, fmt.Errorf("generate composite ML-DSA key: %w", err)
	}
	key := &PrivateKey{profile: profile, pq: pq}
	switch profile {
	case MLDSA44Ed25519:
		_, key.ed25519, err = ed25519.GenerateKey(rand.Reader)
	case MLDSA65P256:
		key.ecdsa, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case MLDSA87P384:
		key.ecdsa, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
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
	encoded := make([]byte, 0, spec.publicSize+1+2*spec.curveBytes)
	encoded = append(encoded, key.pq.PublicKey().Bytes()...)
	switch key.profile {
	case MLDSA44Ed25519:
		if len(key.ed25519) != ed25519.PrivateKeySize {
			return nil, ErrKey
		}
		encoded = append(encoded, key.ed25519.Public().(ed25519.PublicKey)...)
	case MLDSA65P256, MLDSA87P384:
		if key.ecdsa == nil || key.ecdsa.Curve == nil {
			return nil, ErrKey
		}
		traditional, err := key.ecdsa.PublicKey.Bytes()
		if err != nil {
			return nil, ErrKey
		}
		encoded = append(encoded, traditional...)
	}
	return ParsePublicKey(key.profile, encoded)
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
	traditionalSize := ed25519.PublicKeySize
	if spec.curveBytes != 0 {
		traditionalSize = 1 + 2*spec.curveBytes
	}
	if len(encoded) != spec.publicSize+traditionalSize {
		return nil, ErrKey
	}
	pq, err := mldsa.NewPublicKey(spec.parameters, encoded[:spec.publicSize])
	if err != nil {
		return nil, ErrKey
	}
	public := &PublicKey{profile: profile, pq: pq, encoded: append([]byte(nil), encoded...)}
	traditional := encoded[spec.publicSize:]
	switch profile {
	case MLDSA44Ed25519:
		point, err := new(edwards25519.Point).SetBytes(traditional)
		if err != nil || !bytes.Equal(point.Bytes(), traditional) ||
			new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
			return nil, ErrKey
		}
		public.ed25519 = append(ed25519.PublicKey(nil), traditional...)
	case MLDSA65P256, MLDSA87P384:
		curve := elliptic.P256()
		if profile == MLDSA87P384 {
			curve = elliptic.P384()
		}
		public.ecdsa, err = ecdsa.ParseUncompressedPublicKey(curve, traditional)
		if err != nil {
			return nil, ErrKey
		}
	}
	return public, nil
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
	return append([]byte(nil), key.encoded...)
}

func representative(spec profileSpec, message, context []byte) ([]byte, error) {
	if len(context) > 255 {
		return nil, ErrContext
	}
	digest := sha512.Sum512(message)
	out := make([]byte, 0, len(prefix)+len(spec.label)+1+len(context)+len(digest))
	out = append(out, prefix...)
	out = append(out, spec.label...)
	out = append(out, byte(len(context)))
	out = append(out, context...)
	out = append(out, digest[:]...)
	return out, nil
}

// Sign signs the same representative with both components. context is the
// application context; ML-DSA separately receives the profile's fixed label.
// The caller must supply the complete message, not a prehash.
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
	pqSignature, err := key.pq.Sign(rand.Reader, rep, &mldsa.Options{Context: spec.label})
	if err != nil {
		return nil, fmt.Errorf("sign composite ML-DSA component: %w", err)
	}
	var traditional []byte
	switch key.profile {
	case MLDSA44Ed25519:
		if len(key.ed25519) != ed25519.PrivateKeySize {
			return nil, ErrKey
		}
		traditional = ed25519.Sign(key.ed25519, rep)
	case MLDSA65P256:
		if key.ecdsa == nil || key.ecdsa.Curve != elliptic.P256() {
			return nil, ErrKey
		}
		digest := sha256.Sum256(rep)
		traditional, err = ecdsa.SignASN1(rand.Reader, key.ecdsa, digest[:])
	case MLDSA87P384:
		if key.ecdsa == nil || key.ecdsa.Curve != elliptic.P384() {
			return nil, ErrKey
		}
		digest := sha512.Sum384(rep)
		traditional, err = ecdsa.SignASN1(rand.Reader, key.ecdsa, digest[:])
	}
	if err != nil {
		return nil, fmt.Errorf("sign composite traditional component: %w", err)
	}
	if len(pqSignature) != spec.sigSize || len(traditional) == 0 {
		return nil, ErrSignature
	}
	return append(pqSignature, traditional...), nil
}

// Verify accepts a signature only when both components validate for the same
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
	maximumTraditional := ed25519.SignatureSize
	if spec.curveBytes != 0 {
		maximumTraditional = 2*spec.curveBytes + 8
	}
	if len(signature) <= spec.sigSize || len(signature) > spec.sigSize+maximumTraditional {
		return ErrSignature
	}
	pqSignature := signature[:spec.sigSize]
	traditional := signature[spec.sigSize:]
	if err := mldsa.Verify(key.pq, rep, pqSignature, &mldsa.Options{Context: spec.label}); err != nil {
		return ErrSignature
	}
	switch key.profile {
	case MLDSA44Ed25519:
		if len(traditional) == ed25519.SignatureSize && ed25519.Verify(key.ed25519, rep, traditional) {
			return nil
		}
	case MLDSA65P256:
		digest := sha256.Sum256(rep)
		if key.ecdsa != nil && ecdsa.VerifyASN1(key.ecdsa, digest[:], traditional) {
			return nil
		}
	case MLDSA87P384:
		digest := sha512.Sum384(rep)
		if key.ecdsa != nil && ecdsa.VerifyASN1(key.ecdsa, digest[:], traditional) {
			return nil
		}
	}
	return ErrSignature
}
