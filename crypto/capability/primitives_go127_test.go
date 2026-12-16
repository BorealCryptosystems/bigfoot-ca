//go:build go1.27

package capability_test

import (
	"crypto/rand"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestMLDSAPrimitiveRoundTrip(t *testing.T) {
	parameters := []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}
	for _, params := range parameters {
		t.Run(params.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			message := []byte("capability primitive test")
			signature, err := key.Sign(rand.Reader, message, &mldsa.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(key.PublicKey(), message, signature, nil); err != nil {
				t.Fatal(err)
			}
			message[0] ^= 1
			if err := mldsa.Verify(key.PublicKey(), message, signature, nil); err == nil {
				t.Fatal("modified message was accepted")
			}
		})
	}
}
