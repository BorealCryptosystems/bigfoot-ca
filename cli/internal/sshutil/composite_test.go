// Copyright 2026 BorealCryptosystems.
// SPDX-License-Identifier: Apache-2.0

package sshutil

import (
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestInspectCompositePublicKey(t *testing.T) {
	for _, tc := range []struct {
		algorithm string
		typeName  string
	}{
		{ssh.KeyAlgoMLDSA44Ed25519, "ML-DSA-44/ED25519"},
		{ssh.KeyAlgoMLDSA87P384, "ML-DSA-87/ECDSA-P384"},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			private, err := ssh.GenerateCompositeKey(tc.algorithm)
			if errors.Is(err, errors.ErrUnsupported) {
				t.Skip("SSH composite requires Go 1.27")
			}
			if err != nil {
				t.Fatal(err)
			}
			public, err := ssh.NewPublicKey(private.Public())
			if err != nil {
				t.Fatal(err)
			}
			cryptoPublic, err := PublicKey(public)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := cryptoPublic.(*ssh.CompositePublicKey); !ok {
				t.Fatalf("crypto public key type %T", cryptoPublic)
			}
			typeName, _, err := inspectPublicKey(public)
			if err != nil || typeName != tc.typeName {
				t.Fatalf("inspect type=%q err=%v", typeName, err)
			}
			certType, size, err := publicKeyTypeAndSize(&ssh.Certificate{Key: public})
			if err != nil || certType != tc.typeName+"-CERT" || size != 0 {
				t.Fatalf("cert type=%q size=%d err=%v", certType, size, err)
			}
		})
	}
}
