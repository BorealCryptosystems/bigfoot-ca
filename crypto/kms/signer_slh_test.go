// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package kms_test

import (
	"context"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHSignerBindingThroughSoftKMS(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "issuer.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	request := &apiv1.CreateSignerRequest{SigningKey: path, Password: password}
	bound, err := kms.CreateSignerForPublicKey(manager, request, key.Public())
	if err != nil || bound == nil {
		t.Fatalf("SLH signer proof failed: %v", err)
	}
	other, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kms.CreateSignerForPublicKey(manager, request, other.Public()); err == nil {
		t.Fatal("unrelated SLH issuer certificate accepted")
	}
}
