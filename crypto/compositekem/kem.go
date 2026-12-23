// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package compositekem

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"crypto/x509"
	"sync"
)

// PublicKey is an immutable encapsulation key. Its component keys are not
// exported as independent cryptographic objects.
type PublicKey struct {
	params      parameters
	pq          crypto.Encapsulator
	traditional []byte
}

// PrivateKey owns its raw seed and private encoding. Do not copy it.
// Destroy clears these buffers and releases backend handles. The Go runtime
// and the cryptographic providers can retain expanded keys and temporaries.
type PrivateKey struct {
	mu      sync.RWMutex
	profile Profile
	raw     []byte
	public  *PublicKey
	pq      crypto.Decapsulator
	trad    traditionalPrivate
}

type traditionalPrivate interface {
	decapsulate([]byte) ([]byte, error)
	destroy()
}

func (k *PrivateKey) String() string   { return "[composite KEM private key]" }
func (k *PrivateKey) GoString() string { return k.String() }

// Generate samples two fresh dedicated component keys.
func Generate(profile Profile) (*PrivateKey, error) {
	p, err := profile.params()
	if err != nil || !profile.Available() {
		return nil, ErrProfile
	}
	seed := make([]byte, mlkem.SeedSize)
	defer clear(seed)
	if _, err := rand.Read(seed); err != nil {
		return nil, ErrKey
	}
	trad, err := p.generateTraditional()
	defer clear(trad)
	if err != nil {
		return nil, ErrKey
	}
	raw := make([]byte, 0, len(seed)+len(trad))
	raw = append(raw, seed...)
	raw = append(raw, trad...)
	defer clear(raw)
	return p.parsePrivate(raw)
}

func (p parameters) parsePrivate(raw []byte) (*PrivateKey, error) {
	if !p.profile.Available() {
		return nil, ErrProfile
	}
	if len(raw) <= mlkem.SeedSize {
		return nil, ErrKey
	}
	seed := raw[:mlkem.SeedSize]
	var pq crypto.Decapsulator
	var err error
	if p.pq == 768 {
		pq, err = mlkem.NewDecapsulationKey768(seed)
	} else {
		pq, err = mlkem.NewDecapsulationKey1024(seed)
	}
	if err != nil {
		return nil, ErrKey
	}
	sk, encoded, err := p.parseTraditionalPrivate(raw[mlkem.SeedSize:])
	if err != nil {
		return nil, ErrKey
	}
	return &PrivateKey{
		profile: p.profile,
		raw:     bytes.Clone(raw),
		public:  &PublicKey{params: p, pq: pq.Encapsulator(), traditional: encoded},
		pq:      pq, trad: sk,
	}, nil
}

// ParsePublicKey checks both components of an unwrapped section 4.1 encoding.
func ParsePublicKey(profile Profile, raw []byte) (*PublicKey, error) {
	p, err := profile.params()
	if err != nil || !profile.Available() {
		return nil, ErrProfile
	}
	if len(raw) <= p.pqPKSize() || len(raw) > maxPublicSize {
		return nil, ErrKey
	}
	var pq crypto.Encapsulator
	if p.pq == 768 {
		pq, err = mlkem.NewEncapsulationKey768(raw[:p.pqPKSize()])
	} else {
		pq, err = mlkem.NewEncapsulationKey1024(raw[:p.pqPKSize()])
	}
	if err != nil {
		return nil, ErrKey
	}
	trad := raw[p.pqPKSize():]
	if !p.validTraditional(trad) {
		return nil, ErrKey
	}
	return &PublicKey{params: p, pq: pq, traditional: bytes.Clone(trad)}, nil
}

// Profile returns the public profile, or an empty string for a nil receiver.
func (k *PublicKey) Profile() Profile {
	if k == nil {
		return ""
	}
	return k.params.profile
}

// Profile remains available after Destroy.
func (k *PrivateKey) Profile() Profile {
	if k == nil {
		return ""
	}
	return k.profile
}

// PublicKey returns the immutable encapsulation key.
func (k *PrivateKey) PublicKey() (*PublicKey, error) {
	if k == nil {
		return nil, ErrKey
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.public == nil {
		return nil, ErrKey
	}
	return k.public, nil
}

// Destroy prevents further use and waits for ongoing operations to finish.
// A previously returned public key remains usable.
func (k *PrivateKey) Destroy() {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.raw)
	if k.trad != nil {
		k.trad.destroy()
	}
	k.trad = nil
	k.pq = nil
	k.public = nil
	k.raw = nil
}

// Bytes returns an independent copy of the raw section 4.1 encoding.
func (k *PublicKey) Bytes() ([]byte, error) {
	if k == nil || k.pq == nil {
		return nil, ErrKey
	}
	return append(k.pq.Bytes(), k.traditional...), nil
}

// SharesComponent reports reuse of either component across two pairs.
func (k *PublicKey) SharesComponent(other *PublicKey) bool {
	if k == nil || k.pq == nil || other == nil || other.pq == nil {
		return false
	}
	if bytes.Equal(k.pq.Bytes(), other.pq.Bytes()) {
		return true
	}
	if k.params.kind == rsaOAEP && other.params.kind == rsaOAEP {
		key, err := x509.ParsePKCS1PublicKey(other.traditional)
		return err == nil && k.ContainsPublicKey(key)
	}
	return k.params.kind == other.params.kind && k.params.bits == other.params.bits &&
		bytes.Equal(k.traditional, other.traditional)
}

// Encapsulate returns a single ciphertext and a fresh 32-byte shared secret.
// The caller owns both buffers and should clear the secret after use.
func Encapsulate(k *PublicKey) (ciphertext, sharedSecret []byte, err error) {
	if k == nil || k.pq == nil {
		return nil, nil, ErrKey
	}
	pqSecret, pqCT := k.pq.Encapsulate()
	defer clear(pqSecret)
	tradCT, tradSecret, err := k.params.encapsulateTraditional(k.traditional)
	defer clear(tradSecret)
	if err != nil || len(tradCT) != k.params.traditionalCTSize() {
		return nil, nil, ErrEncapsulation
	}
	return append(pqCT, tradCT...), k.combine(pqSecret, tradSecret, tradCT), nil
}

// Decapsulate returns the combined secret. An invalid ML-KEM ciphertext of
// the right length gives implicit rejection. Explicit component failures
// return one error and never expose a component secret.
func Decapsulate(k *PrivateKey, ct []byte) ([]byte, error) {
	if k == nil {
		return nil, ErrKey
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.pq == nil {
		return nil, ErrKey
	}
	p := k.public.params
	if len(ct) != p.profile.CiphertextSize() {
		return nil, ErrCiphertext
	}
	pqSecret, pqErr := k.pq.Decapsulate(ct[:p.pqCTSize()])
	defer clear(pqSecret)
	tradCT := ct[p.pqCTSize():]
	tradSecret, tradErr := k.trad.decapsulate(tradCT)
	defer clear(tradSecret)
	if pqErr != nil || tradErr != nil {
		return nil, ErrCiphertext
	}
	return k.public.combine(pqSecret, tradSecret, tradCT), nil
}

func (k *PublicKey) combine(pqSS, tradSS, tradCT []byte) []byte {
	h := sha3.New256()
	defer h.Reset()
	h.Write(pqSS)
	h.Write(tradSS)
	h.Write(tradCT)
	h.Write(k.traditional)
	h.Write([]byte(k.params.label))
	return h.Sum(nil)
}

func (k *PrivateKey) pairwiseCheck() bool {
	ct, want, err := Encapsulate(k.public)
	defer clear(want)
	if err != nil {
		return false
	}
	got, err := Decapsulate(k, ct)
	defer clear(got)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}
