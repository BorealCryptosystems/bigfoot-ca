//go:build go1.27

package mldsa

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"io"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

func TestExpandedPrivateKeyMalformedFields(t *testing.T) {
	for _, tc := range []struct {
		name      string
		params    Parameters
		s2Start   int
		secretEnd int
		expanded  func(*[PrivateKeySize]byte) []byte
	}{
		{"44", MLDSA44(), 128 + 256*4*3/8, 128 + 256*8*3/8, func(seed *[PrivateKeySize]byte) []byte {
			_, key := mldsa44.NewKeyFromSeed(seed)
			return key.Bytes()
		}},
		{"65", MLDSA65(), 128 + 256*5*4/8, 128 + 256*11*4/8, func(seed *[PrivateKeySize]byte) []byte {
			_, key := mldsa65.NewKeyFromSeed(seed)
			return key.Bytes()
		}},
		{"87", MLDSA87(), 128 + 256*7*3/8, 128 + 256*15*3/8, func(seed *[PrivateKeySize]byte) []byte {
			_, key := mldsa87.NewKeyFromSeed(seed)
			return key.Bytes()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seed [PrivateKeySize]byte
			for i := range seed {
				seed[i] = byte(i)
			}
			expanded := tc.expanded(&seed)
			original, err := NewExpandedPrivateKey(tc.params, expanded)
			if err != nil {
				t.Fatal(err)
			}
			for _, position := range []int{0, 64} { // rho and tr
				changed := bytes.Clone(expanded)
				changed[position] ^= 1
				if _, err := NewExpandedPrivateKey(tc.params, changed); err == nil {
					t.Fatalf("inconsistent public-key hash accepted at position %d", position)
				}
			}
			for _, position := range []int{128, tc.s2Start} {
				changed := bytes.Clone(expanded)
				changed[position] = 0xff // out-of-range s1 or s2 coefficient
				if _, err := NewExpandedPrivateKey(tc.params, changed); err == nil {
					t.Fatalf("out-of-range secret coefficient accepted at %d", position)
				}
			}
			changed := bytes.Clone(expanded)
			changed[32] ^= 1 // K changes signing randomness, not the public key
			kVariant, err := NewExpandedPrivateKey(tc.params, changed)
			if err != nil || !original.Public().(*PublicKey).Equal(kVariant.Public()) {
				t.Fatalf("valid K variant rejected: %v", err)
			}
			for i := range 4 {
				message := []byte{byte(i), 0x42}
				signature, err := kVariant.Sign(rand.Reader, message, crypto.Hash(0))
				if err != nil || Verify(kVariant.Public().(*PublicKey), message, signature, nil) != nil {
					t.Fatal("K variant did not sign")
				}
			}
			// Choose an s2 bit flip that stays within the permitted coefficient
			// range, so rejection cannot come from the range check alone.
			s2Position := -1
			for position := tc.s2Start; position < tc.secretEnd; position++ {
				changed = bytes.Clone(expanded)
				changed[position] ^= 1
				if validLeqEtaEncoding(tc.params, changed) {
					s2Position = position
					break
				}
			}
			if s2Position < 0 {
				t.Fatal("no in-range s2 mutation available")
			}
			if _, err := NewExpandedPrivateKey(tc.params, changed); err == nil {
				t.Fatalf("in-range s2 mutation accepted at %d", s2Position)
			}
			for _, position := range []int{tc.secretEnd, tc.secretEnd + (len(expanded)-tc.secretEnd)/2, len(expanded) - 1} {
				for _, bit := range []byte{1, 0x80} {
					changed = bytes.Clone(expanded)
					changed[position] ^= bit
					if _, err := NewExpandedPrivateKey(tc.params, changed); err == nil {
						t.Fatalf("t0 mutation accepted at %d bit=%02x", position, bit)
					}
				}
			}
			if _, err := original.Sign(rand.Reader, []byte("context"), &Options{Context: "nonempty"}); err == nil {
				t.Fatal("unsupported context accepted")
			}
		})
	}
}

func TestExpandedPrivateKeySignFailsClosed(t *testing.T) {
	var seed [PrivateKeySize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	public, err := NewPrivateKey(MLDSA44(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	key := &ExpandedPrivateKey{inner: invalidSignatureSigner{public: public.Public()},
		public: public.PublicKey(), params: MLDSA44()}
	if signature, err := key.Sign(rand.Reader, []byte("certificate"), crypto.Hash(0)); err == nil || signature != nil {
		t.Fatal("invalid signature escaped the expanded signer")
	}
}

type invalidSignatureSigner struct{ public crypto.PublicKey }

func (s invalidSignatureSigner) Public() crypto.PublicKey { return s.public }

func (s invalidSignatureSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return []byte{1, 2, 3}, nil
}
