// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"

	casdk "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func issuerInitCLIFixture(t *testing.T) (string, string, string) {
	t.Helper()
	home := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	publicFile, privateFile, passwordFile := filepath.Join(home, "public.pem"), filepath.Join(home, "key.pem"), filepath.Join(home, "password")
	require.NoError(t, os.WriteFile(publicFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), 0600))
	password := []byte(rand.Text())
	defer clear(password)
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(password), pemutil.ToFile(privateFile, 0600))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(passwordFile, password, 0600))
	doc := casdk.IssuerInitializationFile{
		Engine:        registry.Bolt,
		Subject:       pkix.Name{CommonName: "CLI initialization"},
		PublicKeyFile: publicFile,
		Source:        casdk.IssuerSourceFile{Local: &casdk.IssuerFileKey{Reference: privateFile, PasswordFile: passwordFile}},
		OtherRoles:    [][]byte{},
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	manifest := filepath.Join(home, "initialization.json")
	require.NoError(t, os.WriteFile(manifest, raw, 0600))
	return manifest, filepath.Join(home, "registry"), filepath.Join(home, "pinned.json")
}

func TestIssuerInitOutputFailureKeepsCSR(t *testing.T) {
	manifest, directory, pin := issuerInitCLIFixture(t)
	flags := []string{"--offline", "--registry-dir", directory, "--registry-config", pin}
	_, err := runIssuerLocal(t, issuerBrokenOutput{}, append([]string{"init", manifest}, flags...)...)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	csr, err := runIssuerLocal(t, nil, append([]string{"initial-csr"}, flags...)...)
	require.NoError(t, err)
	block, rest := pem.Decode([]byte(csr))
	require.NotNil(t, block)
	require.Empty(t, rest)
	request, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, request.CheckSignature())
	_, err = runIssuerLocal(t, nil, append([]string{"init", manifest}, flags...)...)
	require.Error(t, err)
	again, err := runIssuerLocal(t, nil, append([]string{"initial-csr"}, flags...)...)
	require.NoError(t, err)
	require.Equal(t, csr, again)
}

func TestIssuerInitCommandRefusals(t *testing.T) {
	for _, name := range []string{"offline", "relative", "inside-registry", "timeout", "existing-output", "manifest"} {
		t.Run(name, func(t *testing.T) {
			manifest, directory, pin := issuerInitCLIFixture(t)
			args := []string{"init", manifest, "--offline", "--registry-dir", directory, "--registry-config", pin}
			switch name {
			case "offline":
				args = []string{"init", manifest, "--registry-dir", directory, "--registry-config", pin}
			case "relative":
				args[4] = "relative-registry"
			case "inside-registry":
				args[6] = filepath.Join(directory, "pinned.json")
			case "timeout":
				args = append(args, "--timeout", "0s")
			case "existing-output":
				require.NoError(t, os.WriteFile(pin, []byte("preserve existing output"), 0600))
			case "manifest":
				require.NoError(t, os.WriteFile(manifest, []byte(`{"unknown":"private-marker"}`), 0600))
			}
			out, err := runIssuerLocal(t, nil, args...)
			require.Error(t, err)
			require.NotContains(t, out+err.Error(), "private-marker")
			_, err = os.Stat(directory)
			require.True(t, os.IsNotExist(err))
			if name == "existing-output" {
				raw, err := os.ReadFile(pin)
				require.NoError(t, err)
				require.Equal(t, "preserve existing output", string(raw))
			} else {
				_, err = os.Stat(pin)
				require.True(t, os.IsNotExist(err))
			}
		})
	}
}
