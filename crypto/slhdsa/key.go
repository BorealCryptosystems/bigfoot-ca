package slhdsa

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	slhcore "github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/slhcore"
)

// Parsing and signing errors do not include key material or input bytes.
// ErrKey reports an invalid key, ErrSignature a failed signature check, and
// ErrOptions a missing or mismatched signing profile.
var (
	ErrKey       = errors.New("slhdsa: invalid key")
	ErrSignature = errors.New("slhdsa: invalid signature")
	ErrOptions   = errors.New("slhdsa: signature options do not match key profile")
)

// PrivateKey carries the RFC 9909 OID in addition to the FIPS 205 key bytes.
// Its contents are sensitive. The caller must not disclose or persist the key.
type PrivateKey struct {
	profile Profile
	key     slhcore.SecretKey
}

// PublicKey carries the OID that fixes the pure or prehashed mode.
type PublicKey struct {
	profile Profile
	key     slhcore.PublicKey
}

// SigningOptions are required by crypto.Signer.Sign. The profile must equal
// the key's profile. Sign receives the complete message, not an external digest.
type SigningOptions struct {
	Profile Profile
}

// HashFunc is zero because Sign receives the complete message.
func (SigningOptions) HashFunc() crypto.Hash { return 0 }

// GenerateKey creates a key for one exact RFC 9909 profile. A nil random
// source selects crypto/rand.Reader.
func GenerateKey(random io.Reader, profile Profile) (*PrivateKey, error) {
	if !profile.valid() {
		return nil, ErrProfile
	}
	params, err := slhcore.GetParamSet(profile.coreName())
	if err != nil {
		return nil, ErrProfile
	}
	priv, _, err := slhcore.SLHKeygenWithRandom(random, params)
	if err != nil {
		return nil, fmt.Errorf("slhdsa: key generation: %w", err)
	}
	return &PrivateKey{profile: profile, key: priv}, nil
}

// Profile returns the algorithm bound to the private key.
func (k *PrivateKey) Profile() Profile {
	if k == nil {
		return Profile{}
	}
	return k.profile
}

// Profile returns the algorithm bound to the public key.
func (k *PublicKey) Profile() Profile {
	if k == nil {
		return Profile{}
	}
	return k.profile
}

// Public returns the profile-bound public key, or nil for an invalid receiver.
func (k *PrivateKey) Public() crypto.PublicKey {
	public := k.PublicKey()
	if public == nil {
		return nil
	}
	return public
}

// Equal compares both the profile and private-key material.
func (k *PrivateKey) Equal(value crypto.PrivateKey) bool {
	other, ok := value.(*PrivateKey)
	if !ok || k == nil || other == nil || k.profile != other.profile {
		return false
	}
	return k.key.Equal(other.key)
}

// Equal compares both the profile and public-key material.
func (k *PublicKey) Equal(value crypto.PublicKey) bool {
	other, ok := value.(*PublicKey)
	return ok && k != nil && other != nil && k.profile == other.profile &&
		bytes.Equal(k.key.Bytes(), other.key.Bytes())
}

// Bytes returns a separate copy of the raw FIPS 205 public-key bytes.
func (k *PublicKey) Bytes() []byte {
	if k == nil || !k.profile.valid() {
		return nil
	}
	public := k.key.Bytes()
	if len(public) != k.profile.PublicKeySize() {
		return nil
	}
	return public
}

// PublicKey returns an independent public-key value with the same profile.
func (k *PrivateKey) PublicKey() *PublicKey {
	if k == nil || !k.profile.valid() {
		return nil
	}
	public, ok := k.key.Public().(*slhcore.PublicKey)
	if !ok || public == nil {
		return nil
	}
	return &PublicKey{profile: k.profile, key: *public}
}

// Sign requires typed options to prevent an upstream crypto.Signer caller from
// silently changing or omitting the mode. The message is signed with an empty
// FIPS 205 context, as required for X.509 by RFC 9909.
func (k *PrivateKey) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	var requested Profile
	switch options := opts.(type) {
	case SigningOptions:
		requested = options.Profile
	case *SigningOptions:
		if options == nil {
			return nil, ErrOptions
		}
		requested = options.Profile
	default:
		return nil, ErrOptions
	}
	if k == nil || requested != k.profile {
		return nil, ErrOptions
	}
	return k.SignMessage(random, message)
}

// SignMessage signs the complete message under the key's bound profile.
// A nil random source uses crypto/rand.Reader.
func (k *PrivateKey) SignMessage(random io.Reader, message []byte) ([]byte, error) {
	if k == nil || !k.profile.valid() {
		return nil, ErrKey
	}
	if random == nil {
		random = rand.Reader
	}
	var (
		sig slhcore.Signature
		err error
	)
	if k.profile.mode == Pure {
		sig, err = slhcore.SLHSign(random, message, nil, k.key)
	} else {
		sig, err = slhcore.HashSLHSign(random, message, nil, k.profile.prehash(), k.key)
	}
	if err != nil {
		return nil, fmt.Errorf("slhdsa: signing: %w", err)
	}
	encoded := sig.Bytes()
	if len(encoded) != k.profile.SignatureSize() {
		return nil, ErrSignature
	}
	return encoded, nil
}

// Verify checks the exact key profile, signature size, and complete message.
func Verify(key *PublicKey, profile Profile, message, signature []byte) error {
	return verifyContext(key, profile, message, signature, nil)
}

func verifyContext(key *PublicKey, profile Profile, message, signature, context []byte) error {
	if key == nil || !key.profile.valid() || len(key.key.Bytes()) != key.profile.PublicKeySize() {
		return ErrKey
	}
	if !profile.valid() || profile != key.profile {
		return ErrProfile
	}
	if len(signature) != profile.SignatureSize() {
		return ErrSignature
	}
	params, err := slhcore.GetParamSet(profile.coreName())
	if err != nil {
		return ErrProfile
	}
	parsed, err := slhcore.LoadSignature(params, signature)
	if err != nil {
		return ErrSignature
	}
	verified := false
	if profile.mode == Pure {
		verified = slhcore.SLHVerify(message, parsed, context, key.key)
	} else {
		verified = slhcore.HashSLHVerify(message, parsed, context, profile.prehash(), key.key)
	}
	if !verified {
		return ErrSignature
	}
	return nil
}
