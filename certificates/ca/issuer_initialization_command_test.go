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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestIssuerOmittedDriverCommand(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN to exercise omitted drivers")
	}
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2, registry.PostgreSQL, registry.MySQL} {
		if _, err := nosql.DriverScope(string(engine)); err == nil {
			continue
		} else {
			require.ErrorIs(t, err, database.ErrOpNotSupported)
		}
		t.Run(string(engine), func(t *testing.T) {
			doc, manifest, _ := issuerInitializationFixture(t, engine, "local")
			dir := t.TempDir()
			if engine == registry.PostgreSQL || engine == registry.MySQL {
				doc.RegistryDatabase = &IssuerRegistryDatabase{Type: string(engine), DataSourceFile: filepath.Join(dir, "unavailable")}
			}
			writeIssuerInitialization(t, manifest, doc)
			// The diagnostic must precede even reading the public key.
			require.NoError(t, os.Remove(doc.PublicKeyFile))
			registryDir, pin := filepath.Join(dir, "site"), filepath.Join(dir, "pins")
			cmd := exec.CommandContext(t.Context(), binary, "ca", "issuer", "init", manifest, "--offline", "--registry-dir", registryDir, "--registry-config", pin)
			out, err := cmd.CombinedOutput()
			require.Error(t, err)
			require.Contains(t, string(out), "database driver unavailable")
			require.NoDirExists(t, registryDir)
			require.NoFileExists(t, pin)
		})
	}
}

func TestIssuerInitializationCommand(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN to exercise the local initialization command")
	}
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(string(engine)+"/"+mode, func(t *testing.T) {
				doc, manifest, public := issuerInitializationFixture(t, engine, mode)
				writeIssuerInitialization(t, manifest, doc)
				home := t.TempDir()
				directory, pinFile := filepath.Join(home, "registry"), filepath.Join(home, "pinned.json")
				run := func(args ...string) ([]byte, error) {
					ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, binary, append([]string{"ca", "issuer"}, args...)...)
					return cmd.Output()
				}
				flags := []string{"--offline", "--registry-dir", directory, "--registry-config", pinFile}
				out, err := run(append([]string{"init", manifest, "--json"}, flags...)...)
				require.NoError(t, err)
				var response struct {
					Authority  string `json:"authority"`
					Generation string `json:"generation"`
					KeyRef     string `json:"keyRef"`
					SHA256     string `json:"sha256"`
					CSR        string `json:"csr"`
				}
				require.NoError(t, json.Unmarshal(out, &response))
				input, err := os.Open(pinFile)
				require.NoError(t, err)
				cfg, readErr := registry.ReadInventoryConfiguration(input)
				closeErr := input.Close()
				require.NoError(t, readErr)
				require.NoError(t, closeErr)
				require.Equal(t, cfg.Site.Authority.String(), response.Authority)
				require.Equal(t, cfg.Site.Attempt.String(), response.Generation)
				require.Equal(t, hex.EncodeToString(cfg.Site.KeyPlan[:]), response.KeyRef)
				require.Equal(t, hex.EncodeToString(cfg.CSR[:]), response.SHA256)
				csr, err := run(append([]string{"initial-csr"}, flags...)...)
				require.NoError(t, err)
				require.Equal(t, response.CSR, string(csr))
				block, rest := pem.Decode(csr)
				require.NotNil(t, block)
				require.Empty(t, rest)
				request, err := x509.ParseCertificateRequest(block.Bytes)
				require.NoError(t, err)
				require.NoError(t, request.CheckSignature())
				require.Equal(t, public, request.RawSubjectPublicKeyInfo)
				// The parent signs outside Bigfoot. Only its public certificates
				// are passed back to the command; its key is never a source file.
				root, issuer := signInitialRequest(t, request)
				rootFile, chainFile := filepath.Join(home, "root.pem"), filepath.Join(home, "chain.pem")
				rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root})
				require.NoError(t, os.WriteFile(rootFile, rootPEM, 0600))
				chainPEM := append(rootPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer})...)
				require.NoError(t, os.WriteFile(chainFile, chainPEM, 0600))
				digest := sha256.Sum256(root)
				anchor := hex.EncodeToString(digest[:])
				_, err = run(append([]string{"trust", rootFile, "--fingerprint", anchor}, flags...)...)
				require.NoError(t, err)
				out, err = run(append([]string{"import", chainFile, "--generation", response.Generation, "--key-ref", response.KeyRef, "--anchor", anchor, "--json"}, flags...)...)
				require.NoError(t, err)
				var imported struct {
					Version string `json:"version"`
				}
				require.NoError(t, json.Unmarshal(out, &imported))
				version := sha256.Sum256(issuer)
				require.Equal(t, hex.EncodeToString(version[:]), imported.Version)
				_, err = run(append([]string{"init", manifest}, flags...)...)
				require.Error(t, err, "an existing output cannot be overwritten")
				otherOutput := filepath.Join(home, "second.json")
				_, err = run("init", manifest, "--offline", "--registry-dir", directory, "--registry-config", otherOutput)
				require.Error(t, err, "an existing site cannot be reinitialized")
				_, err = os.Stat(otherOutput)
				require.True(t, os.IsNotExist(err), "the empty reservation must be removed")
				again, err := run(append([]string{"initial-csr"}, flags...)...)
				require.NoError(t, err)
				require.Equal(t, csr, again)
			})
		}
	}
}

func signInitialRequest(t *testing.T, request *x509.CertificateRequest) ([]byte, []byte) {
	t.Helper()
	root, child, _ := signInitialRequestWithStatus(t, request)
	return root, child
}

func signInitialRequestWithStatus(t *testing.T, request *x509.CertificateRequest) ([]byte, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	at := time.Now().UTC().Truncate(time.Second)
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Offline parent"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore:             at.Add(-time.Hour),
		NotAfter:              at.Add(time.Hour),
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	require.NoError(t, err)
	parent, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	child := *root
	child.SerialNumber = big.NewInt(2)
	child.Subject = request.Subject
	child.RawSubject = request.RawSubject
	public, _, err := decision.ParseSigningKey(request.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	var childDER []byte
	switch public := public.(type) {
	case *composite.PublicKey:
		childDER, err = composite.CreateCompositeSubjectCertificate(&child, rootDER, public, key, limits)
	case *slhdsa.PublicKey:
		childDER, err = composite.CreateSLHSubjectCertificateFromIssuer(&child, rootDER, public, key, limits)
	default:
		childDER, err = x509.CreateCertificate(rand.Reader, &child, parent, public, key)
	}
	require.NoError(t, err)
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: at, NextUpdate: at.Add(30 * time.Minute),
	}, parent, key)
	require.NoError(t, err)
	return rootDER, childDER, crl
}

func TestIssuerInitializationPKCS11(t *testing.T) {
	if os.Getenv("BIGFOOT_PKCS11_TEST_MODULE") == "" {
		t.Skip("requires the isolated real PKCS#11 fixture")
	}
	t.Run("portable", func(t *testing.T) {
		f := issuerFileSetupMode(t, "pkcs11-portable")
		pin := f.doc.Sources[0].LocalKeyRef
		require.NotEmpty(t, pin)
		f.doc.Sources[0].LocalKeyRef = f.doc.Sources[0].KeyRef
		writeIssuerDocument(t, f.filename, f.doc)
		refused, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
		require.Error(t, err)
		require.Nil(t, refused)
		f.doc.Sources[0].LocalKeyRef = pin
		writeIssuerDocument(t, f.filename, f.doc)
		exerciseIssuerFiles(t, f)
	})
	key, source, selection, manager, closeProvider := issuerTokenTestKey(t)
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	ref := source.Reference()
	closeProvider()
	home := t.TempDir()
	publicFile, manifest := filepath.Join(home, "public.pem"), filepath.Join(home, "initialization.json")
	require.NoError(t, os.WriteFile(publicFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), 0600))
	doc := IssuerInitializationFile{
		Engine:        registry.Bolt,
		Subject:       pkix.Name{CommonName: "Token issuer"},
		PublicKeyFile: publicFile,
		Source:        IssuerSourceFile{KeyRef: hex.EncodeToString(ref[:]), Token: selection},
		TokenManagers: []IssuerTokenManager{*manager},
		OtherRoles:    [][]byte{},
	}
	writeIssuerInitialization(t, manifest, doc)
	directory := filepath.Join(home, "registry")
	result, err := InitializeIssuerRegistry(t.Context(), directory, manifest)
	require.NoError(t, err)
	request, err := x509.ParseCertificateRequest(result.CSR)
	require.NoError(t, err)
	require.NoError(t, request.CheckSignature())
	require.Equal(t, public, request.RawSubjectPublicKeyInfo)
	require.Equal(t, ref, result.Configuration.Site.KeyPlan)
	_, err = InitializeIssuerRegistry(t.Context(), directory, manifest)
	require.ErrorIs(t, err, registry.ErrConflict)
}
