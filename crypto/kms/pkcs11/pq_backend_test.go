//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"crypto"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/miekg/pkcs11"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestPQRequestValidationBeforeTokenUse(t *testing.T) {
	manager := &PKCS11{}
	for _, request := range []*apiv1.CreateKeyRequest{
		{Name: "pkcs11:id=01;object=test", SignatureProfile: "unknown"},
		{Name: "pkcs11:id=01;object=test", SignatureProfile: "ML-DSA-44", SignatureAlgorithm: apiv1.MLDSA65},
		{Name: "pkcs11:id=01;object=test", SignatureProfile: "ML-DSA-44", Extractable: true},
		{Name: "pkcs11:id=01;object=test", SignatureProfile: "ML-DSA-44", Bits: 2048},
		{Name: "pkcs11:id=01;object=test", SignatureProfile: slhdsa.Profiles()[0].String(), SignatureAlgorithm: apiv1.ECDSAWithSHA256},
	} {
		if response, err := manager.CreateKey(request); err == nil || response != nil {
			t.Fatalf("invalid PQ request accepted: %+v", request)
		}
	}
	if _, err := manager.GetPublicKey(&apiv1.GetPublicKeyRequest{
		Name: "pkcs11:id=01;object=test", SignatureProfile: "unknown",
	}); err == nil {
		t.Fatal("unknown public key profile accepted")
	}
	if _, err := manager.CreateSigner(&apiv1.CreateSignerRequest{
		SigningKey: "pkcs11:id=01;object=test", SignatureProfile: "unknown",
	}); err == nil {
		t.Fatal("unknown signer profile accepted")
	}
}

func TestPQObjectRequiresIDAndLabel(t *testing.T) {
	for _, name := range []string{
		"pkcs11:id=01", "pkcs11:object=issuer", "pkcs11:",
	} {
		if _, _, err := parsePQObject(name); err == nil {
			t.Fatalf("partial PQ identity %q was accepted", name)
		}
	}
	id, label, err := parsePQObject("pkcs11:id=01;object=issuer")
	if err != nil || len(id) != 1 || id[0] != 1 || string(label) != "issuer" {
		t.Fatalf("complete PQ identity = %x, %q, %v", id, label, err)
	}
}

func TestPQSignerRejectsInvalidOptionsAndOversizedMessage(t *testing.T) {
	profile, err := parsePQProfile(slhdsa.Profiles()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	signer := &pqSigner{profile: profile}
	if err := pqValidateSignerOptions(profile, &slhdsa.SigningOptions{Profile: profile.slh}); err != nil {
		t.Fatalf("matching pointer options were refused: %v", err)
	}
	for _, options := range []crypto.SignerOpts{nil, crypto.Hash(0), slhdsa.SigningOptions{Profile: slhdsa.Profiles()[1]}} {
		if signature, err := signer.Sign(rand.Reader, []byte("message"), options); err == nil || signature != nil {
			t.Fatal("invalid SLH-DSA options accepted")
		}
	}
	if signature, err := signer.Sign(rand.Reader, make([]byte, maxPQMessageSize+1),
		slhdsa.SigningOptions{Profile: profile.slh}); err == nil || signature != nil {
		t.Fatal("oversized message accepted")
	}
	if !strings.HasPrefix(profile.name, "SLH-DSA-") {
		t.Fatalf("unexpected profile %q", profile.name)
	}
	if mldsa.Supported {
		mlProfile, err := parsePQProfile("ML-DSA-44")
		if err != nil {
			t.Fatal(err)
		}
		mlSigner := &pqSigner{profile: mlProfile}
		for _, options := range []crypto.SignerOpts{crypto.Hash(0), &mldsa.Options{}} {
			if err := pqValidateSignerOptions(mlProfile, options); err != nil {
				t.Fatalf("empty-context ML-DSA options were refused: %v", err)
			}
		}
		for _, options := range []crypto.SignerOpts{nil, crypto.SHA256, &mldsa.Options{Context: "not empty"}} {
			if signature, err := mlSigner.Sign(rand.Reader, []byte("message"), options); err == nil || signature != nil {
				t.Fatal("invalid ML-DSA options accepted")
			}
		}
	}
}

func TestPQPublicKeyRepresentationAndSignatureBinding(t *testing.T) {
	if mldsa.Supported {
		private, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		profile, err := parsePQProfile("ML-DSA-44")
		if err != nil {
			t.Fatal(err)
		}
		public, err := pqPublicKey(profile, private.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		message := []byte("PKCS11 binding test")
		signature, err := private.Sign(rand.Reader, message, crypto.Hash(0))
		if err != nil || pqVerifySignature(public, profile, message, signature, "") != nil {
			t.Fatal("ML-DSA public key did not verify the matching signature")
		}
		if pqVerifySignature(public, profile, []byte("changed"), signature, "") == nil {
			t.Fatal("ML-DSA signature verified on changed message")
		}
	}
	for _, slhProfile := range []slhdsa.Profile{slhdsa.Profiles()[0], slhdsa.Profiles()[12]} {
		private, err := slhdsa.GenerateKey(rand.Reader, slhProfile)
		if err != nil {
			t.Fatal(err)
		}
		profile, err := parsePQProfile(slhProfile.String())
		if err != nil {
			t.Fatal(err)
		}
		public, err := pqPublicKey(profile, private.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		message := []byte("PKCS11 binding test")
		signature, err := private.Sign(rand.Reader, message, slhdsa.SigningOptions{Profile: slhProfile})
		if err != nil || pqVerifySignature(public, profile, message, signature, "") != nil {
			t.Fatal("SLH-DSA public key did not verify the matching signature")
		}
		if pqVerifySignature(public, profile, []byte("changed"), signature, "") == nil {
			t.Fatal("SLH-DSA signature verified on changed message")
		}
	}
}

func TestPQPrivateAttributeValidation(t *testing.T) {
	profile, err := parsePQProfile(slhdsa.Profiles()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	valid := map[uint][]byte{
		pkcs11.CKA_KEY_TYPE:          pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, profile.keyType()).Value,
		attributeParameterSet:        pkcs11.NewAttribute(attributeParameterSet, profile.parameterSet).Value,
		pkcs11.CKA_SENSITIVE:         {1},
		pkcs11.CKA_EXTRACTABLE:       {0},
		pkcs11.CKA_PRIVATE:           {1},
		pkcs11.CKA_TOKEN:             {1},
		pkcs11.CKA_SIGN:              {1},
		pkcs11.CKA_LOCAL:             {1},
		pkcs11.CKA_ALWAYS_SENSITIVE:  {1},
		pkcs11.CKA_NEVER_EXTRACTABLE: {1},
	}
	if !pqPrivateAttributesValid(valid, profile) {
		t.Fatal("valid private key attributes were refused")
	}
	for _, attribute := range []uint{
		pkcs11.CKA_KEY_TYPE, attributeParameterSet,
		pkcs11.CKA_SENSITIVE, pkcs11.CKA_EXTRACTABLE,
		pkcs11.CKA_PRIVATE, pkcs11.CKA_TOKEN, pkcs11.CKA_SIGN,
		pkcs11.CKA_LOCAL, pkcs11.CKA_ALWAYS_SENSITIVE,
		pkcs11.CKA_NEVER_EXTRACTABLE,
	} {
		changed := make(map[uint][]byte, len(valid))
		for kind, value := range valid {
			changed[kind] = append([]byte(nil), value...)
		}
		changed[attribute] = []byte{0xff}
		if pqPrivateAttributesValid(changed, profile) {
			t.Fatalf("modified attribute %#x was accepted", attribute)
		}
	}
}
