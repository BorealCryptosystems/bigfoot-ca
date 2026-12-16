//go:build go1.27

package keyutil

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestCompositeFingerprintUsesSubjectPublicKeyBits(t *testing.T) {
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		first, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		firstPublic, err := first.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		actual, err := Fingerprint(firstPublic)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(firstPublic.Bytes())
		expected := "SHA256:" + base64.StdEncoding.EncodeToString(digest[:])
		if actual != expected {
			t.Fatalf("profile %d: fingerprint differs from RFC 5280 BIT STRING convention", profile)
		}
		second, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		secondPublic, err := second.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		other, err := Fingerprint(secondPublic)
		if err != nil || other == actual {
			t.Fatalf("profile %d: distinct composite key fingerprint was not distinct: %v", profile, err)
		}
	}
	var missing *composite.PublicKey
	if _, err := Fingerprint(missing); err == nil {
		t.Fatal("missing composite public key was accepted")
	}
}
