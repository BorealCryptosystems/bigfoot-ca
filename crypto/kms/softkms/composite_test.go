// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package softkms

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
)

func TestKMSCompositeProviderSelection(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pair + with; punctuation")
	ref, err := CompositeReference(file)
	if err != nil {
		t.Fatal(err)
	}
	explicit := &apiv1.Options{Type: apiv1.SoftKMS}
	if ValidateCompositeSelection(explicit, ref) != nil || ValidateCompositeSelection(nil, file) != nil {
		t.Fatal("valid provider selection refused")
	}
	for _, tc := range []struct {
		opts *apiv1.Options
		key  string
	}{
		{nil, ref},
		{&apiv1.Options{}, file},
		{&apiv1.Options{URI: "softkms:"}, ref},
		{&apiv1.Options{Type: apiv1.PKCS11}, ref},
		{&apiv1.Options{Type: apiv1.SoftKMS, URI: "pkcs11:"}, ref},
		{explicit, file},
		{explicit, ref + pqPart},
		{explicit, ref + "?part=traditional"},
		{explicit, ref + "%00"},
		{explicit, "softkms:composite=relative"},
	} {
		if ValidateCompositeSelection(tc.opts, tc.key) == nil {
			t.Fatal("ambiguous manager or invalid key accepted")
		}
	}
}

func TestKMSCompositePairIsolation(t *testing.T) {
	profile := composite.MLDSA44Ed25519
	if !profile.Available() {
		t.Skip("requires Go 1.27")
	}
	dir := t.TempDir()
	manager, err := New(t.Context(), apiv1.Options{Type: apiv1.SoftKMS})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	path := filepath.Join(dir, "issuer")
	ref, err := CompositeReference(path)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := manager.CreateCompositePair(ref, profile, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.CreateCompositePair(ref, profile, password); err == nil {
		t.Fatal("overwrote key")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatal("unexpected private copies")
	}
	if _, err := localkey.OpenEncrypted(path, profile, spki, password); err == nil {
		t.Fatal("provider object opened as local key")
	}
	pq, trad, err := CompositeReferences(ref, password)
	if err != nil {
		t.Fatal(err)
	}
	other, err := CompositeReference(filepath.Join(dir, "unrelated"))
	if err != nil {
		t.Fatal(err)
	}
	_, foreign, err := CompositeReferences(other, password)
	if err != nil {
		t.Fatal(err)
	}
	wrong := make([]byte, len(password))
	copy(wrong, password)
	defer clear(wrong)
	wrong[0] ^= 1
	badPQ, badTrad, err := CompositeReferences(ref, wrong)
	if err != nil {
		t.Fatal(err)
	}
	for _, refs := range [][2]composite.KMSKeyReference{
		{pq, foreign}, {pq, pq}, {trad, pq}, {pq, badTrad}, {badPQ, badTrad},
		{pq, {Name: path, Password: password}},
	} {
		if signer, err := manager.OpenCompositePair(profile, refs[0], refs[1], spki); err == nil || signer != nil {
			t.Fatal("invalid pair accepted")
		}
	}
	localPath := filepath.Join(dir, "local")
	localSPKI, err := localkey.CreateEncrypted(localPath, profile, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.OpenCompositePair(profile, pq, trad, localSPKI); err == nil {
		t.Fatal("unrelated issuer accepted")
	}
	localRef, err := CompositeReference(localPath)
	if err != nil {
		t.Fatal(err)
	}
	left, right, err := CompositeReferences(localRef, password)
	if err != nil {
		t.Fatal(err)
	}
	// The key format is deliberately shared. Authentication errors must
	// not reveal whether a file uses the other password domain.
	if _, err := manager.OpenCompositePair(profile, left, right, localSPKI); err != errPair {
		t.Fatal("local pair exposed a distinguishable authentication result")
	}
	if _, err := manager.OpenCompositePair(profile, badPQ, badTrad, spki); err != errPair {
		t.Fatal("wrong password exposed a distinguishable authentication result")
	}
}
