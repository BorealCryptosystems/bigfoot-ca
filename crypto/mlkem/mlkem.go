// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package mlkem provides the three FIPS 203 key encapsulation parameter sets.
// Keys in this package are not signing keys. A shared secret returned by
// Encapsulate or Decapsulate must be handled as secret material by the caller.
package mlkem

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

var (
	// ErrProfile indicates an unknown ML-KEM parameter set or OID.
	ErrProfile = errors.New("mlkem: unsupported parameter set")
	// ErrKey indicates a missing, malformed or inconsistent key.
	ErrKey = errors.New("mlkem: invalid key")
	// ErrCiphertext indicates an invalid ciphertext length. A correctly
	// sized but invalid ciphertext uses ML-KEM's implicit rejection instead.
	ErrCiphertext = errors.New("mlkem: invalid ciphertext")
)

// Profile identifies one FIPS 203 parameter set. It is not a signature
// algorithm and must never be used as a certificate issuer algorithm.
type Profile string

const (
	// MLKEM512 is the FIPS 203 parameter set with a 1,632-byte expanded key.
	MLKEM512 Profile = "ML-KEM-512"
	// MLKEM768 is the FIPS 203 parameter set with a 2,400-byte expanded key.
	MLKEM768 Profile = "ML-KEM-768"
	// MLKEM1024 is the FIPS 203 parameter set with a 3,168-byte expanded key.
	MLKEM1024 Profile = "ML-KEM-1024"
)

func (profile Profile) scheme() (kem.Scheme, error) {
	switch profile {
	case MLKEM512:
		return mlkem512.Scheme(), nil
	case MLKEM768:
		return mlkem768.Scheme(), nil
	case MLKEM1024:
		return mlkem1024.Scheme(), nil
	default:
		return nil, ErrProfile
	}
}

// PublicKey is an ML-KEM encapsulation key bound to one parameter set.
type PublicKey struct {
	combined *compositekem.PublicKey
	profile  Profile
	key      kem.PublicKey
}

// PrivateKey is an ML-KEM decapsulation key bound to one parameter set.
// It retains an owned seed when available, alongside CIRCL's expanded key.
// Destroy clears the owned seed and invalidates the object. Go and CIRCL do
// not guarantee erasure of their internal copies or the expanded key. A
// PrivateKey value must not be copied after first use.
type PrivateKey struct {
	combined *compositekem.PrivateKey
	noCopy   noCopy
	profile  Profile
	mu       sync.RWMutex
	key      kem.PrivateKey
	seed     []byte
}

// noCopy makes go vet warn about accidental copies of a live key or mutex.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// Generate samples a 64-byte seed from crypto/rand, derives the key pair,
// and retains the seed for the RFC 9935 preferred PKCS#8 representation.
func Generate(profile Profile) (*PrivateKey, error) {
	if profile.IsComposite() {
		key, err := compositekem.Generate(compositekem.Profile(profile))
		if err != nil {
			return nil, err
		}
		return &PrivateKey{profile: profile, combined: key}, nil
	}
	scheme, err := profile.scheme()
	if err != nil {
		return nil, err
	}
	seed := make([]byte, scheme.SeedSize())
	if _, err := rand.Read(seed); err != nil {
		clear(seed)
		return nil, fmt.Errorf("mlkem: generate %s: %w", profile, err)
	}
	_, key := scheme.DeriveKeyPair(seed)
	return &PrivateKey{profile: profile, key: key, seed: seed}, nil
}

// ParsePublicKey checks the exact raw FIPS 203 encoding and its parameter set.
func ParsePublicKey(profile Profile, raw []byte) (*PublicKey, error) {
	if profile.IsComposite() {
		key, err := compositekem.ParsePublicKey(compositekem.Profile(profile), raw)
		if err != nil {
			return nil, ErrKey
		}
		return &PublicKey{profile: profile, combined: key}, nil
	}
	scheme, err := profile.scheme()
	if err != nil {
		return nil, err
	}
	if len(raw) != scheme.PublicKeySize() {
		return nil, ErrKey
	}
	key, err := scheme.UnmarshalBinaryPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("mlkem: parse public key: %w", ErrKey)
	}
	return &PublicKey{profile: profile, key: key}, nil
}

// ParseExpandedPrivateKey checks the exact expanded FIPS 203 encoding,
// including CIRCL's decapsulation-key hash check and a pairwise KEM test,
// before accepting it.
func ParseExpandedPrivateKey(profile Profile, raw []byte) (*PrivateKey, error) {
	scheme, err := profile.scheme()
	if err != nil {
		return nil, err
	}
	if len(raw) != scheme.PrivateKeySize() {
		return nil, ErrKey
	}
	key, err := scheme.UnmarshalBinaryPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("mlkem: parse private key: %w", ErrKey)
	}
	canonical, err := key.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("mlkem: parse private key: %w", ErrKey)
	}
	defer clear(canonical)
	if subtle.ConstantTimeCompare(canonical, raw) != 1 {
		return nil, ErrKey
	}
	ciphertext, expected, err := scheme.Encapsulate(key.Public())
	if err != nil {
		return nil, fmt.Errorf("mlkem: pairwise check: %w", ErrKey)
	}
	defer clear(expected)
	actual, err := scheme.Decapsulate(key, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("mlkem: pairwise check: %w", ErrKey)
	}
	defer clear(actual)
	if subtle.ConstantTimeCompare(expected, actual) != 1 {
		return nil, ErrKey
	}
	return &PrivateKey{profile: profile, key: key}, nil
}

// DerivePrivateKey derives an expanded key from a 64-byte FIPS 203 seed.
// It retains its own copy for PKCS#8 export. The caller still owns and
// should clear its input buffer when no longer needed.
func DerivePrivateKey(profile Profile, seed []byte) (*PrivateKey, error) {
	scheme, err := profile.scheme()
	if err != nil {
		return nil, err
	}
	if len(seed) != scheme.SeedSize() {
		return nil, ErrKey
	}
	ownedSeed := bytes.Clone(seed)
	_, key := scheme.DeriveKeyPair(ownedSeed)
	return &PrivateKey{profile: profile, key: key, seed: ownedSeed}, nil
}

// Destroy clears the seed owned by this object and makes the private key
// unusable. It is safe to call concurrently with other methods, but cannot
// wipe CIRCL's expanded key or implicit Go copies from memory.
func (key *PrivateKey) Destroy() {
	if key == nil {
		return
	}
	key.mu.Lock()
	defer key.mu.Unlock()
	if key.combined != nil {
		key.combined.Destroy()
		key.combined = nil
	}
	clear(key.seed)
	key.seed = nil
	key.key = nil
}

// Profile returns the parameter set of the public key, or the empty value
// for a nil receiver.
func (key *PublicKey) Profile() Profile {
	if key == nil {
		return ""
	}
	return key.profile
}

// Profile returns the parameter set of the private key, or the empty value
// for a nil receiver.
func (key *PrivateKey) Profile() Profile {
	if key == nil {
		return ""
	}
	return key.profile
}

// Bytes returns a distinct raw public-key encoding. The caller owns it.
func (key *PublicKey) Bytes() ([]byte, error) {
	if key != nil && key.combined != nil {
		return key.combined.Bytes()
	}
	if key == nil || key.key == nil {
		return nil, ErrKey
	}
	return key.key.MarshalBinary()
}

// PublicKey returns the encapsulation key corresponding to the private key.
// It shares the underlying CIRCL key object and must not be mutated.
func (key *PrivateKey) PublicKey() (*PublicKey, error) {
	if key == nil {
		return nil, ErrKey
	}
	key.mu.RLock()
	defer key.mu.RUnlock()
	if key.combined != nil {
		pub, err := key.combined.PublicKey()
		if err != nil {
			return nil, ErrKey
		}
		return &PublicKey{profile: key.profile, combined: pub}, nil
	}
	if key.key == nil {
		return nil, ErrKey
	}
	return &PublicKey{profile: key.profile, key: key.key.Public()}, nil
}

// Encapsulate returns a ciphertext and a new shared secret. The caller owns
// both returned buffers and should clear the secret as soon as practical.
func Encapsulate(key *PublicKey) (ciphertext, sharedSecret []byte, err error) {
	if key != nil && key.combined != nil {
		return compositekem.Encapsulate(key.combined)
	}
	if key == nil || key.key == nil {
		return nil, nil, ErrKey
	}
	scheme, err := key.profile.scheme()
	if err != nil {
		return nil, nil, err
	}
	ciphertext, sharedSecret, err = scheme.Encapsulate(key.key)
	if err != nil {
		return nil, nil, fmt.Errorf("mlkem: encapsulate: %w", err)
	}
	return ciphertext, sharedSecret, nil
}

// Decapsulate returns the shared secret for a ciphertext of the right size.
// ML-KEM uses implicit rejection: a wrong but correctly sized ciphertext can
// yield a different secret without an error. Applications must authenticate
// that secret, for example through the ACME PoP MAC, before accepting proof.
func Decapsulate(key *PrivateKey, ciphertext []byte) ([]byte, error) {
	if key == nil {
		return nil, ErrKey
	}
	key.mu.RLock()
	defer key.mu.RUnlock()
	if key.combined != nil {
		return compositekem.Decapsulate(key.combined, ciphertext)
	}
	if key.key == nil {
		return nil, ErrKey
	}
	scheme, err := key.profile.scheme()
	if err != nil {
		return nil, err
	}
	if len(ciphertext) != scheme.CiphertextSize() {
		return nil, ErrCiphertext
	}
	secret, err := scheme.Decapsulate(key.key, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("mlkem: decapsulate: %w", ErrCiphertext)
	}
	return secret, nil
}
