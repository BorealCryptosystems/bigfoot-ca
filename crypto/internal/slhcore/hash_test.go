// Copyright 2026 BorealCryptosystems.
// SPDX-License-Identifier: Apache-2.0

package slh_dsa

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/slhcore/internal"
)

func TestGeneratedPublicKeyDoesNotRetainSecretBacking(t *testing.T) {
	params := SlhDsaSha2_128f()
	key, public, err := SLHKeygen(params)
	if err != nil {
		t.Fatal(err)
	}
	secret := reflect.ValueOf(key.InternalSecretKey())
	publicValue := reflect.ValueOf(public.InternalPublicKey())
	secretStart := uintptr(secret.FieldByName("skseed").UnsafePointer())
	publicSeed := uintptr(publicValue.FieldByName("pkseed").UnsafePointer())
	secretRoot := uintptr(secret.FieldByName("pkroot").UnsafePointer())
	publicRoot := uintptr(publicValue.FieldByName("pkroot").UnsafePointer())
	if publicSeed >= secretStart && publicSeed < secretStart+uintptr(3*params.N) {
		t.Fatal("public key retains the secret seed allocation")
	}
	if publicRoot == secretRoot {
		t.Fatal("public key retains the secret root allocation")
	}
	if !bytes.Equal(public.Bytes(), key.Public().(*PublicKey).Bytes()) {
		t.Fatal("public key changed while separating its backing storage")
	}
	message := []byte("generated public key remains usable")
	signature, err := SLHSignDeterministic(message, nil, key)
	if err != nil || !SLHVerify(message, signature, nil, public) {
		t.Fatalf("generated public key does not verify: %v", err)
	}
}

func TestSecretDerivedOutputHasNoTail(t *testing.T) {
	for _, tc := range []struct {
		name   string
		length int
		funcs  internal.ParamSetFuncs
	}{
		{"SHA2-128", 16, ParamSetSha2Cat1{}},
		{"SHA2-192", 24, ParamSetSha2Cat3{}},
		{"SHA2-256", 32, ParamSetSha2Cat5{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := bytes.Repeat([]byte{0x5a}, tc.length)
			public := bytes.Repeat([]byte{0xa5}, tc.length)
			output := tc.funcs.PrfMsg(secret, public, []byte("message"), tc.length)
			if len(output) != tc.length || cap(output) != tc.length {
				t.Fatalf("PrfMsg retains an inaccessible derived tail: len=%d cap=%d", len(output), cap(output))
			}
			prf := tc.funcs.PRF(public, secret, internal.NewAddress(), tc.length)
			if len(prf) != tc.length || cap(prf) != tc.length {
				t.Fatalf("PRF retains an inaccessible derived tail: len=%d cap=%d", len(prf), cap(prf))
			}
			clear(secret)
			clear(output)
			clear(prf)
		})
	}
}

func TestNilRandomSignsDeterministically(t *testing.T) {
	params := SlhDsaSha2_128f()
	key, public, err := SLHKeygen(params)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("deterministic signing")
	firstPure, err := SLHSign(nil, message, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	secondPure, err := SLHSign(nil, message, nil, key)
	if err != nil || !bytes.Equal(firstPure.Bytes(), secondPure.Bytes()) || !SLHVerify(message, firstPure, nil, public) {
		t.Fatalf("Pure deterministic signing failed: %v", err)
	}
	firstHash, err := HashSLHSign(nil, message, nil, PreHashSHA256, key)
	if err != nil {
		t.Fatal(err)
	}
	secondHash, err := HashSLHSign(nil, message, nil, PreHashSHA256, key)
	if err != nil || !bytes.Equal(firstHash.Bytes(), secondHash.Bytes()) ||
		!HashSLHVerify(message, firstHash, nil, PreHashSHA256, public) {
		t.Fatalf("Hash deterministic signing failed: %v", err)
	}
}

func TestPureVerifyRejectsMismatchedParameters(t *testing.T) {
	key, _, err := SLHKeygen(SlhDsaSha2_128f())
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SLHSign(nil, []byte("message"), nil, key)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPublic, err := SLHKeygen(SlhDsaSha2_192f())
	if err != nil {
		t.Fatal(err)
	}
	if SLHVerify([]byte("message"), signature, nil, otherPublic) {
		t.Fatal("mismatched parameter set accepted")
	}
}

type recordingReader struct {
	buffer []byte
	fail   bool
}

func (r *recordingReader) Read(p []byte) (int, error) {
	r.buffer = p
	count := len(p)
	if r.fail {
		count /= 2
	}
	for i := 0; i < count; i++ {
		p[i] = byte(i + 1)
	}
	if r.fail {
		return count, io.ErrUnexpectedEOF
	}
	return count, nil
}

func assertCleared(t *testing.T, buffer []byte) {
	t.Helper()
	if len(buffer) == 0 {
		t.Fatal("reader did not observe a buffer")
	}
	for _, value := range buffer {
		if value != 0 {
			t.Fatal("owned random buffer was not cleared")
		}
	}
}

func TestHashSignVerify(t *testing.T) {
	cases := []struct {
		name    string
		params  func() internal.ParamSet
		prehash PreHash
	}{
		{"SHA2-128f", SlhDsaSha2_128f, PreHashSHA256},
		{"SHA2-192f", SlhDsaSha2_192f, PreHashSHA512},
		{"SHAKE-128f", SlhDsaShake_128f, PreHashSHAKE128},
		{"SHAKE-256f", SlhDsaShake_256f, PreHashSHAKE256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, public, err := SLHKeygen(tc.params())
			if err != nil {
				t.Fatal(err)
			}
			message := []byte("hash signature cross-check")
			signature, err := HashSLHSign(nil, message, nil, tc.prehash, key)
			if err != nil {
				t.Fatal(err)
			}
			if !HashSLHVerify(message, signature, nil, tc.prehash, public) {
				t.Fatal("Hash signature rejected")
			}
			if HashSLHVerify([]byte("changed"), signature, nil, tc.prehash, public) {
				t.Fatal("changed message accepted")
			}
			if HashSLHVerify(message, signature, []byte("ctx"), tc.prehash, public) {
				t.Fatal("changed context accepted")
			}
			if SLHVerify(message, signature, nil, public) {
				t.Fatal("Hash signature accepted as Pure")
			}
		})
	}
}

func TestHashRandomBufferCleared(t *testing.T) {
	params := SlhDsaSha2_128f()
	key, _, err := SLHKeygen(params)
	if err != nil {
		t.Fatal(err)
	}
	for _, fail := range []bool{false, true} {
		reader := &recordingReader{fail: fail}
		_, err := HashSLHSign(reader, []byte("message"), nil, PreHashSHA256, key)
		if fail && err == nil || !fail && err != nil {
			t.Fatalf("unexpected sign result, fail=%t: %v", fail, err)
		}
		assertCleared(t, reader.buffer)
	}
}

func TestPureRandomBufferCleared(t *testing.T) {
	params := SlhDsaSha2_128f()
	key, _, err := SLHKeygen(params)
	if err != nil {
		t.Fatal(err)
	}
	for _, fail := range []bool{false, true} {
		reader := &recordingReader{fail: fail}
		_, err := SLHSign(reader, []byte("message"), nil, key)
		if fail && err == nil || !fail && err != nil {
			t.Fatalf("unexpected sign result, fail=%t: %v", fail, err)
		}
		assertCleared(t, reader.buffer)
	}
}

func TestKeygenFailureClearsSeeds(t *testing.T) {
	reader := &recordingReader{fail: true}
	_, _, err := SLHKeygenWithRandom(reader, SlhDsaSha2_128f())
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("unexpected keygen error: %v", err)
	}
	assertCleared(t, reader.buffer)
}

func TestKeygenReaderCannotRetainKey(t *testing.T) {
	reader := &recordingReader{}
	key, public, err := SLHKeygenWithRandom(reader, SlhDsaSha2_128f())
	if err != nil {
		t.Fatal(err)
	}
	assertCleared(t, reader.buffer)
	for i := range reader.buffer {
		reader.buffer[i] = 0xff
	}
	signature, err := HashSLHSign(nil, []byte("message"), nil, PreHashSHA256, key)
	if err != nil {
		t.Fatal(err)
	}
	if !HashSLHVerify([]byte("message"), signature, nil, PreHashSHA256, public) {
		t.Fatal("reader changed retained key material")
	}
}

func TestImportedKeyRootConsistency(t *testing.T) {
	params := SlhDsaSha2_128f()
	key, _, err := SLHKeygen(params)
	if err != nil {
		t.Fatal(err)
	}
	raw := key.Bytes()
	if _, err := LoadSecretKey(params, raw); err != nil {
		t.Fatalf("valid key refused: %v", err)
	}
	for _, index := range []int{0, len(raw) / 2, len(raw) - 1} {
		mutated := append([]byte(nil), raw...)
		mutated[index] ^= 1
		if _, err := LoadSecretKey(params, mutated); err == nil {
			t.Fatalf("inconsistent key accepted at offset %d", index)
		}
		clear(mutated)
	}
	clear(raw)
}
