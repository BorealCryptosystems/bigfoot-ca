package kms_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

func TestCreateSignerForPublicKeyClassic(t *testing.T) {
	expected, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manager := &softkms.SoftKMS{}
	request := &apiv1.CreateSignerRequest{Signer: expected}
	signer, err := kms.CreateSignerForPublicKey(manager, request, expected.Public())
	if err != nil || signer != expected {
		t.Fatalf("matching classic signer refused: %v", err)
	}
	if signer, err := kms.CreateSignerForPublicKey(manager, request, other.Public()); err == nil || signer != nil {
		t.Fatal("mismatched classic signer accepted")
	}
	if signer, err := kms.CreateSignerForPublicKey(manager, nil, expected.Public()); err == nil || signer != nil {
		t.Fatal("missing signer request accepted")
	}
	if signer, err := kms.CreateSignerForPublicKey(manager, request, nil); err == nil || signer != nil {
		t.Fatal("missing expected public key accepted")
	}
}
