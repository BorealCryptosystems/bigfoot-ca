//go:build go1.27

package pemutil_test

import (
	"crypto/rand"
	"encoding/pem"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestMLDSAEncryptedPEMRejectsWrongPassword(t *testing.T) {
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(name, func(t *testing.T) {
			key, err := keyutil.GenerateKey("AKP", name, 0)
			if err != nil {
				t.Fatal(err)
			}
			signer, ok := key.(*mldsa.PrivateKey)
			if !ok {
				t.Fatalf("wrong key type: %T", key)
			}
			password := make([]byte, 32)
			if _, err := rand.Read(password); err != nil {
				t.Fatal(err)
			}
			block, err := pemutil.Serialize(signer, pemutil.WithPassword(password))
			if err != nil {
				t.Fatal(err)
			}
			encoded := pem.EncodeToMemory(block)
			parsed, err := pemutil.Parse(encoded, pemutil.WithPassword(password))
			if err != nil || !keyutil.Equal(signer, parsed) {
				t.Fatalf("encrypted key round-trip failed: %v", err)
			}
			wrongPassword := append([]byte(nil), password...)
			wrongPassword[0] ^= 1
			if _, err := pemutil.Parse(encoded, pemutil.WithPassword(wrongPassword)); err == nil {
				t.Fatal("encrypted key accepted an incorrect password")
			}
		})
	}
}
