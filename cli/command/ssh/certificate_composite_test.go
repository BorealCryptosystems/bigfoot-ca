// Copyright 2026 BorealCryptosystems.
// SPDX-License-Identifier: Apache-2.0

package ssh

import (
	"errors"
	"testing"

	xssh "golang.org/x/crypto/ssh"
)

func TestGenerateSSHKeyPairComposite(t *testing.T) {
	for _, algorithm := range []string{xssh.KeyAlgoMLDSA44Ed25519, xssh.KeyAlgoMLDSA87P384} {
		t.Run(algorithm, func(t *testing.T) {
			public, private, err := generateSSHKeyPair("", "", 0, algorithm)
			if errors.Is(err, errors.ErrUnsupported) {
				t.Skip("SSH composite requires Go 1.27")
			}
			if err != nil {
				t.Fatal(err)
			}
			key, ok := private.(*xssh.CompositePrivateKey)
			if !ok {
				t.Fatalf("private key has type %T", private)
			}
			pub, err := xssh.NewPublicKey(public)
			if err != nil || pub.Type() != algorithm {
				t.Fatalf("public key: type=%T err=%v", public, err)
			}
			signer, err := xssh.NewSignerFromSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			message := []byte("SSH composite CLI")
			signature, err := signer.Sign(nil, message)
			if err != nil {
				t.Fatal(err)
			}
			if err := pub.Verify(message, signature); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, _, err := generateSSHKeyPair("", "", 0, "unknown-ssh-composite"); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("unknown algorithm: got %v, want unsupported", err)
	}
}

func TestGenerateSSHRekeyKeyPairComposite(t *testing.T) {
	for _, algorithm := range []string{xssh.KeyAlgoMLDSA44Ed25519, xssh.KeyAlgoMLDSA87P384} {
		t.Run(algorithm, func(t *testing.T) {
			previous, err := xssh.GenerateCompositeKey(algorithm)
			if errors.Is(err, errors.ErrUnsupported) {
				t.Skip("SSH composite requires Go 1.27")
			}
			if err != nil {
				t.Fatal(err)
			}
			previousPublic, err := xssh.NewPublicKey(previous.Public())
			if err != nil {
				t.Fatal(err)
			}
			selected := compositeSSHAlgorithm(previousPublic)
			if selected != algorithm {
				t.Fatalf("selected %q, want %q", selected, algorithm)
			}
			public, private, err := generateSSHRekeyKeyPair(selected)
			if err != nil {
				t.Fatal(err)
			}
			newPublic, err := xssh.NewPublicKey(public)
			if err != nil || newPublic.Type() != algorithm {
				t.Fatalf("rekey public type=%T err=%v", public, err)
			}
			if _, ok := private.(*xssh.CompositePrivateKey); !ok {
				t.Fatalf("rekey private type %T", private)
			}
		})
	}
	classicPublic, _, err := generateSSHRekeyKeyPair("")
	if err != nil {
		t.Fatal(err)
	}
	classic, err := xssh.NewPublicKey(classicPublic)
	if err != nil {
		t.Fatal(err)
	}
	if compositeSSHAlgorithm(classic) != "" {
		t.Error("classic key selected a composite algorithm")
	}
}
