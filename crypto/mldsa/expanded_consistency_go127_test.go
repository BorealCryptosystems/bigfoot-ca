//go:build go1.27

package mldsa

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

func TestExpandedKeyConsistencyAgainstGeneratedKeys(t *testing.T) {
	for _, tc := range []struct {
		name      string
		params    Parameters
		s2Start   int
		secretEnd int
		generate  func(*[32]byte) []byte
	}{
		{"44", MLDSA44(), 128 + 256*4*3/8, 128 + 256*8*3/8, func(seed *[32]byte) []byte {
			_, key := mldsa44.NewKeyFromSeed(seed)
			return key.Bytes()
		}},
		{"65", MLDSA65(), 128 + 256*5*4/8, 128 + 256*11*4/8, func(seed *[32]byte) []byte {
			_, key := mldsa65.NewKeyFromSeed(seed)
			return key.Bytes()
		}},
		{"87", MLDSA87(), 128 + 256*7*3/8, 128 + 256*15*3/8, func(seed *[32]byte) []byte {
			_, key := mldsa87.NewKeyFromSeed(seed)
			return key.Bytes()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for iteration := range 64 {
				seed := sha256.Sum256([]byte(fmt.Sprintf("bigfoot-ca validation fixture %s %d", tc.name, iteration)))
				expanded := tc.generate(&seed)
				imported, err := NewExpandedPrivateKey(tc.params, expanded)
				if err != nil {
					t.Fatalf("valid generated key %d refused: %v", iteration, err)
				}
				goKey, err := NewPrivateKey(tc.params, seed[:])
				if err != nil || !goKey.PublicKey().Equal(imported.Public()) {
					t.Fatalf("generated key %d changed public identity: %v", iteration, err)
				}
				changed := bytes.Clone(expanded)
				position := tc.secretEnd + (iteration*37)%(len(changed)-tc.secretEnd)
				changed[position] ^= 1 << (iteration % 8)
				if _, err := NewExpandedPrivateKey(tc.params, changed); err == nil {
					t.Fatalf("t0 mutation %d at byte %d accepted", iteration, position)
				}
				// An in-range s2 mutation can leave the public key unchanged.
				// It must still be refused because its stored t0 is now stale.
				publicBefore := circlPublicForTest(t, tc.name, expanded)
				found := false
				for position := tc.s2Start; position < tc.secretEnd; position++ {
					changed = bytes.Clone(expanded)
					changed[position] ^= 1
					if !validLeqEtaEncoding(tc.params, changed) ||
						!bytes.Equal(publicBefore, circlPublicForTest(t, tc.name, changed)) {
						continue
					}
					found = true
					if _, err := NewExpandedPrivateKey(tc.params, changed); err == nil {
						t.Fatalf("in-range s2 mutation %d at byte %d accepted", iteration, position)
					}
					break
				}
				if !found {
					t.Fatalf("no same-public-key s2 mutation for generated key %d", iteration)
				}
			}
		})
	}
}

func circlPublicForTest(t *testing.T, name string, encoded []byte) []byte {
	t.Helper()
	switch name {
	case "44":
		key := new(mldsa44.PrivateKey)
		if err := key.UnmarshalBinary(encoded); err != nil {
			t.Fatal(err)
		}
		return key.Public().(*mldsa44.PublicKey).Bytes()
	case "65":
		key := new(mldsa65.PrivateKey)
		if err := key.UnmarshalBinary(encoded); err != nil {
			t.Fatal(err)
		}
		return key.Public().(*mldsa65.PublicKey).Bytes()
	case "87":
		key := new(mldsa87.PrivateKey)
		if err := key.UnmarshalBinary(encoded); err != nil {
			t.Fatal(err)
		}
		return key.Public().(*mldsa87.PublicKey).Bytes()
	default:
		t.Fatal("unsupported test parameter set")
		return nil
	}
}

func BenchmarkExpandedKeyImport(b *testing.B) {
	for _, tc := range []struct {
		name     string
		params   Parameters
		generate func(*[32]byte) []byte
	}{
		{"44", MLDSA44(), func(seed *[32]byte) []byte {
			_, key := mldsa44.NewKeyFromSeed(seed)
			return key.Bytes()
		}},
		{"65", MLDSA65(), func(seed *[32]byte) []byte {
			_, key := mldsa65.NewKeyFromSeed(seed)
			return key.Bytes()
		}},
		{"87", MLDSA87(), func(seed *[32]byte) []byte {
			_, key := mldsa87.NewKeyFromSeed(seed)
			return key.Bytes()
		}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var seed [32]byte
			encoded := tc.generate(&seed)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := NewExpandedPrivateKey(tc.params, encoded); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
