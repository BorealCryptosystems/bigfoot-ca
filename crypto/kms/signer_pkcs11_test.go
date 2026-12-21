//go:build go1.27 && cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package kms_test

import (
	"crypto"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestPQPKCS11BindingRequiresExpectedProfile(t *testing.T) {
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	slhKey, err := slhdsa.GenerateKey(rand.Reader, slhdsa.Profiles()[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, public := range []struct {
		name    string
		wrong   string
		correct string
		pub     crypto.PublicKey
	}{
		{"ML-DSA", "ML-DSA-65", "ML-DSA-44", mlKey.Public()},
		{"SLH-DSA", slhdsa.Profiles()[1].String(), slhdsa.Profiles()[0].String(), slhKey.Public()},
	} {
		t.Run(public.name, func(t *testing.T) {
			request := &apiv1.CreateSignerRequest{
				SigningKey: "pkcs11:id=01;object=test", SignatureProfile: public.wrong,
			}
			_, err := kms.CreateSignerForPublicKey(&pkcs11.PKCS11{}, request, public.pub)
			if err == nil || !strings.Contains(err.Error(), "profile") {
				t.Fatalf("mismatched profile was not refused: %v", err)
			}
			request.SignatureProfile = public.correct
			_, err = kms.CreateSignerForPublicKey(&pkcs11.PKCS11{}, request, public.pub)
			if err == nil || !strings.Contains(err.Error(), "PKCS#11 backend is unavailable") {
				t.Fatalf("matching profile did not enter PKCS#11 path: %v", err)
			}
		})
	}
}
