// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func issuerInitializationFixture(t *testing.T, engine registry.Engine, mode string) (IssuerInitializationFile, string, []byte) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	publicFile := filepath.Join(dir, "public.pem")
	require.NoError(t, os.WriteFile(publicFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), 0600))
	privateFile, passwordFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "password")
	pass := []byte(rand.Text())
	defer clear(pass)
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(pass), pemutil.ToFile(privateFile, 0600))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(passwordFile, pass, 0600))
	doc := IssuerInitializationFile{
		Engine:        engine,
		Subject:       pkix.Name{CommonName: "Initial issuer", Organization: []string{"Example"}},
		PublicKeyFile: publicFile,
		OtherRoles:    [][]byte{},
	}
	selection := &IssuerFileKey{Reference: privateFile, PasswordFile: passwordFile}
	if mode == "softkms" {
		doc.Source.Software = selection
	} else {
		doc.Source.Local = selection
	}
	return doc, filepath.Join(dir, "initialization.json"), public
}

func writeIssuerInitialization(t *testing.T, path string, doc IssuerInitializationFile) {
	t.Helper()
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0600))
}

func TestIssuerInitialization(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(string(engine)+"/"+mode, func(t *testing.T) {
				doc, filename, public := issuerInitializationFixture(t, engine, mode)
				writeIssuerInitialization(t, filename, doc)
				directory := filepath.Join(t.TempDir(), "registry")
				result, err := InitializeIssuerRegistry(t.Context(), directory, filename)
				require.NoError(t, err)
				require.Equal(t, result.Configuration.Site.Attempt, result.Generation)
				require.Equal(t, engine, result.Configuration.Site.Engine)
				require.Equal(t, registry.Digest(sha256.Sum256(public)), result.Configuration.PublicKey)
				request, err := x509.ParseCertificateRequest(result.CSR)
				require.NoError(t, err)
				require.NoError(t, request.CheckSignature())
				require.Equal(t, public, request.RawSubjectPublicKeyInfo)
				require.Equal(t, doc.Subject.String(), request.Subject.String())
				s, err := registry.Open(directory, result.Configuration)
				require.NoError(t, err)
				csr, err := s.InitialCSR()
				require.NoError(t, err)
				require.Equal(t, result.CSR, csr)
				revision, err := s.CurrentRevision()
				require.NoError(t, err)
				require.Equal(t, registry.Revision{Number: result.Configuration.Revision}, revision)
				require.NoError(t, s.Close())
				again, err := InitializeIssuerRegistry(t.Context(), directory, filename)
				require.ErrorIs(t, err, registry.ErrConflict)
				require.Nil(t, again)
				s, err = registry.Open(directory, result.Configuration)
				require.NoError(t, err)
				csr, err = s.InitialCSR()
				require.NoError(t, err)
				require.Equal(t, result.CSR, csr)
				require.NoError(t, s.Close())
			})
		}
	}
}

func TestIssuerInitializationRefusals(t *testing.T) {
	for _, name := range []string{"missing-roles", "same-role", "two-modes", "key-reference", "engine", "public-input", "unknown-field", "duplicate-field", "canceled", "nil-context", "empty-password"} {
		t.Run(name, func(t *testing.T) {
			doc, filename, public := issuerInitializationFixture(t, registry.Bolt, "local")
			ctx := t.Context()
			switch name {
			case "missing-roles":
				doc.OtherRoles = nil
			case "same-role":
				doc.OtherRoles = [][]byte{public}
			case "two-modes":
				doc.Source.Software = doc.Source.Local
			case "key-reference":
				doc.Source.KeyRef = strings.Repeat("a", 64)
			case "engine":
				doc.Engine = "unknown"
			case "public-input":
				doc.PublicKeyFile = doc.Source.Local.PasswordFile
			case "empty-password":
				require.NoError(t, os.WriteFile(doc.Source.Local.PasswordFile, []byte("\n"), 0600))
			case "nil-context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			writeIssuerInitialization(t, filename, doc)
			if name == "unknown-field" || name == "duplicate-field" {
				raw, err := os.ReadFile(filename)
				require.NoError(t, err)
				field := `"unknown":"private-marker",`
				if name == "duplicate-field" {
					field = `"Engine":"bbolt",`
				}
				raw = append([]byte("{"+field), raw[1:]...)
				require.NoError(t, os.WriteFile(filename, raw, 0600))
			}
			directory := filepath.Join(t.TempDir(), "registry")
			result, err := InitializeIssuerRegistry(ctx, directory, filename)
			require.Error(t, err)
			require.Nil(t, result)
			require.NotContains(t, err.Error(), "private-marker")
			_, err = os.Stat(directory)
			require.True(t, os.IsNotExist(err))
		})
	}
}

func TestIssuerInitializationFailedAttemptIsNotRepeated(t *testing.T) {
	doc, filename, _ := issuerInitializationFixture(t, registry.Bolt, "local")
	password, err := os.ReadFile(doc.Source.Local.PasswordFile)
	require.NoError(t, err)
	defer clear(password)
	require.NoError(t, os.WriteFile(doc.Source.Local.PasswordFile, []byte(rand.Text()), 0600))
	writeIssuerInitialization(t, filename, doc)
	directory := filepath.Join(t.TempDir(), "registry")
	result, err := InitializeIssuerRegistry(t.Context(), directory, filename)
	require.Error(t, err)
	require.Nil(t, result)
	intent, err := registry.ReadIntent(directory)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(doc.Source.Local.PasswordFile, password, 0600))
	result, err = InitializeIssuerRegistry(t.Context(), directory, filename)
	require.ErrorIs(t, err, registry.ErrConflict)
	require.Nil(t, result)
	after, err := registry.ReadIntent(directory)
	require.NoError(t, err)
	require.Equal(t, intent, after)
}
