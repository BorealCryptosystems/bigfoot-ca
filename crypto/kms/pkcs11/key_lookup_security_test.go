//go:build cgo && !nopkcs11

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pkcs11

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/ThalesGroup/crypto11"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
)

type lookupOnlyP11 struct {
	P11
	signers []crypto11.Signer
	err     error
}

func (p lookupOnlyP11) FindKeyPairs(_, _ []byte) ([]crypto11.Signer, error) {
	return p.signers, p.err
}

type lookupSigner struct {
	crypto.Signer
}

func (lookupSigner) Delete() error { return nil }

func TestFindKeyPairFailsClosedOnAmbiguousOrUntrustedResponse(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := lookupSigner{Signer: key}
	const secret = "pin-secret-sentinel"
	tests := []struct {
		name string
		ctx  lookupOnlyP11
	}{
		{"ambiguous", lookupOnlyP11{signers: []crypto11.Signer{signer, signer}}},
		{"module error", lookupOnlyP11{err: errors.New(secret)}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := findKeyPair(test.ctx, []byte{1}, []byte("key"))
			if got != nil || err == nil || strings.Contains(err.Error(), secret) {
				t.Fatalf("lookup = %v, %v", got, err)
			}
		})
	}
	if got, err := findKeyPair(lookupOnlyP11{}, []byte{1}, []byte("key")); got != nil || !errors.Is(err, apiv1.NotFoundError{}) {
		t.Fatalf("missing lookup = %v, %v", got, err)
	}
}

func TestPKCS11NumericURIErrorDoesNotEchoValue(t *testing.T) {
	const secret = "pin-secret-sentinel"
	for _, name := range []string{"slot-id", "max-sessions"} {
		_, err := New(context.Background(), apiv1.Options{
			URI: "pkcs11:token=token;" + name + "=" + secret,
		})
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
