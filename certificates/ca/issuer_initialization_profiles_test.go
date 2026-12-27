// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/stretchr/testify/require"
)

func TestIssuerInitializationProfileCommands(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN for the initialization profile commands")
	}
	for _, profile := range []string{"ML-DSA-65", "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f", "ML-DSA-44-Ed25519"} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				doc, manifest, spki, keyFile := issuerInitializationProfile(t, profile, mode)
				writeIssuerInitialization(t, manifest, doc)
				before, err := os.ReadFile(keyFile)
				require.NoError(t, err)
				home := t.TempDir()
				directory, pin := filepath.Join(home, "registry"), filepath.Join(home, "pinned.json")
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, binary, "ca", "issuer", "init", manifest, "--offline", "--registry-dir", directory, "--registry-config", pin, "--json")
				out, err := cmd.Output()
				require.NoError(t, err)
				var result struct {
					CSR string `json:"csr"`
				}
				require.NoError(t, json.Unmarshal(out, &result))
				block, rest := pem.Decode([]byte(result.CSR))
				require.NotNil(t, block)
				require.Empty(t, rest)
				input, err := os.Open(pin)
				require.NoError(t, err)
				cfg, readErr := registry.ReadInventoryConfiguration(input)
				closeErr := input.Close()
				require.NoError(t, readErr)
				require.NoError(t, closeErr)
				require.Equal(t, registry.Digest(sha256.Sum256(spki)), cfg.PublicKey)
				require.Equal(t, registry.Digest(sha256.Sum256(block.Bytes)), cfg.CSR)
				s, err := registry.Open(directory, cfg)
				require.NoError(t, err)
				stored, err := s.InitialCSR()
				require.NoError(t, err)
				require.Equal(t, block.Bytes, stored)
				require.NoError(t, s.Close())
				after, err := os.ReadFile(keyFile)
				require.NoError(t, err)
				require.Equal(t, sha256.Sum256(before), sha256.Sum256(after), "initialization must not replace the key")
			})
		}
	}
}

func issuerInitializationProfile(t *testing.T, name, mode string) (IssuerInitializationFile, string, []byte, string) {
	t.Helper()
	dir := t.TempDir()
	password := []byte(rand.Text())
	defer clear(password)
	keyFile, passwordFile, publicFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "password"), filepath.Join(dir, "public.pem")
	var signer crypto.Signer
	var public, encrypted []byte
	var err error
	if name == "ML-DSA-44-Ed25519" && mode == "softkms" {
		manager, err := softkms.New(t.Context(), apiv1.Options{Type: apiv1.SoftKMS})
		require.NoError(t, err)
		ref, err := softkms.CompositeReference(keyFile)
		require.NoError(t, err)
		public, err = manager.CreateCompositePair(ref, composite.MLDSA44Ed25519, password)
		closeErr := manager.Close()
		require.NoError(t, err)
		require.NoError(t, closeErr)
	} else if name == "ML-DSA-44-Ed25519" {
		key, err := composite.Generate(composite.MLDSA44Ed25519)
		require.NoError(t, err)
		pub, err := key.PublicKey()
		require.NoError(t, err)
		public, err = composite.MarshalSubjectPublicKeyInfo(pub, composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
		require.NoError(t, err)
		encrypted, err = localkey.MarshalEncrypted(key, password)
		require.NoError(t, err)
	} else if name == "ML-DSA-65" {
		signer, err = mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		public, err = x509.MarshalPKIXPublicKey(signer.Public())
		require.NoError(t, err)
	} else {
		kind := slhdsa.Pure
		if name == "HashSLH-DSA-SHA2-128f" {
			kind = slhdsa.Hash
		}
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, kind)
		require.NoError(t, err)
		key, err := slhdsa.GenerateKey(rand.Reader, profile)
		require.NoError(t, err)
		signer = key
		public, err = slhdsa.MarshalSPKI(key.PublicKey())
		require.NoError(t, err)
	}
	if signer != nil {
		block, err := pemutil.Serialize(signer, pemutil.WithPKCS8(true), pemutil.WithPassword(password))
		require.NoError(t, err)
		encrypted = pem.EncodeToMemory(block)
	}
	if encrypted != nil {
		require.NoError(t, os.WriteFile(keyFile, encrypted, 0600))
	}
	require.NoError(t, os.WriteFile(passwordFile, password, 0600))
	require.NoError(t, os.WriteFile(publicFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), 0600))
	doc := IssuerInitializationFile{
		Engine:        registry.Bolt,
		Subject:       pkix.Name{CommonName: "Initial " + name},
		PublicKeyFile: publicFile,
		OtherRoles:    [][]byte{},
	}
	selection := &IssuerFileKey{Reference: keyFile, PasswordFile: passwordFile}
	if mode == "softkms" {
		if name == "ML-DSA-44-Ed25519" {
			selection.Reference, err = softkms.CompositeReference(keyFile)
			require.NoError(t, err)
		}
		doc.Source.Software = selection
	} else {
		doc.Source.Local = selection
	}
	return doc, filepath.Join(dir, "initialization.json"), public, keyFile
}

func TestIssuerInitializationDoesNotChangeCompositeProvider(t *testing.T) {
	doc, manifest, _, keyFile := issuerInitializationProfile(t, "ML-DSA-44-Ed25519", "local")
	ref, err := softkms.CompositeReference(keyFile)
	require.NoError(t, err)
	doc.Source.Software = &IssuerFileKey{Reference: ref, PasswordFile: doc.Source.Local.PasswordFile}
	doc.Source.Local = nil
	writeIssuerInitialization(t, manifest, doc)
	result, err := InitializeIssuerRegistry(t.Context(), filepath.Join(t.TempDir(), "registry"), manifest)
	require.Error(t, err, "a local encrypted pair is not a SoftKMS object")
	require.Nil(t, result)
}
