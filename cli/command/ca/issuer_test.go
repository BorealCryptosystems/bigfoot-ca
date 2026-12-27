// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

type issuerLocalFixture struct {
	dir, config, anchorFile, chainFile string
	cfg                                registry.Config
	anchor, issuer, csr, parentCRL     []byte
	generation                         uuid.UUID
}

func newIssuerLocalFixture(t *testing.T) issuerLocalFixture {
	t.Helper()
	dir, config, cfg, key := inventoryCLIKeySite(t)
	s, err := registry.Open(dir, cfg)
	require.NoError(t, err)
	closed := false
	t.Cleanup(func() {
		if !closed {
			require.NoError(t, s.Close())
		}
	})
	csr, err := s.InitialCSR()
	require.NoError(t, err)
	req, err := x509.ParseCertificateRequest(csr)
	require.NoError(t, err)
	generation := uuid.New()
	_, err = s.EnrollCSR(registry.Enrollment{
		ID: cfg.Site.Attempt, Generation: generation, KeyRef: cfg.Site.KeyPlan,
		SubjectDER: req.RawSubject, SPKI: req.RawSubjectPublicKeyInfo,
	}, nil)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	closed = true
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	at := time.Now().UTC().Truncate(time.Second)
	root := inventoryCA(t, rootKey, nil, nil, 1, at)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: req.Subject, IsCA: true, BasicConstraintsValid: true,
		KeyUsage:  x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, &key.PublicKey, rootKey)
	require.NoError(t, err)
	f := issuerLocalFixture{dir: dir, config: config, cfg: cfg, anchor: root.Raw, issuer: der, csr: csr, generation: generation}
	f.parentCRL, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: at, NextUpdate: at.Add(30 * time.Minute),
	}, root, rootKey)
	require.NoError(t, err)
	f.anchorFile = f.write(t, root.Raw)
	f.chainFile = f.write(t, root.Raw, der)
	return f
}

func (f issuerLocalFixture) write(t *testing.T, certificates ...[]byte) string {
	t.Helper()
	var raw bytes.Buffer
	for _, der := range certificates {
		require.NoError(t, pem.Encode(&raw, &pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	path := filepath.Join(t.TempDir(), "certificates.pem")
	require.NoError(t, os.WriteFile(path, raw.Bytes(), 0600))
	return path
}

func (f issuerLocalFixture) flags() []string {
	return []string{"--offline", "--registry-dir", f.dir, "--registry-config", f.config}
}

func (f issuerLocalFixture) trust() []string {
	return append([]string{"trust", f.anchorFile, "--fingerprint", inventoryHex(sha256.Sum256(f.anchor))}, f.flags()...)
}

func (f issuerLocalFixture) importArgs() []string {
	return append([]string{"import", f.chainFile, "--generation", f.generation.String(),
		"--key-ref", inventoryHex(f.cfg.Site.KeyPlan), "--anchor", inventoryHex(sha256.Sum256(f.anchor))}, f.flags()...)
}

func runIssuerLocal(t *testing.T, writer io.Writer, args ...string) (string, error) {
	t.Helper()
	var output bytes.Buffer
	app := cli.NewApp()
	app.Writer, app.ErrWriter = &output, &output
	if writer != nil {
		app.Writer = writer
	}
	for _, c := range command.Retrieve() {
		if c.Name == "ca" {
			app.Commands = []cli.Command{c}
		}
	}
	require.Len(t, app.Commands, 1)
	err := app.Run(append([]string{"bigfoot", "ca", "issuer"}, args...))
	return output.String(), err
}

func TestIssuerLocalCommands(t *testing.T) {
	exerciseIssuerLocal(t, func(t *testing.T, args ...string) (string, error) {
		return runIssuerLocal(t, nil, args...)
	})
}

func TestIssuerLocalBinary(t *testing.T) {
	exerciseIssuerLocal(t, issuerBinaryRunner(t))
}

func issuerBinaryRunner(t *testing.T) func(*testing.T, ...string) (string, error) {
	t.Helper()
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN to exercise the compiled command")
	}
	require.True(t, filepath.IsAbs(binary))
	home := t.TempDir()
	return func(t *testing.T, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, append([]string{"ca", "issuer"}, args...)...)
		cmd.Env = isolatedStepEnvironment(home)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
}

func exerciseIssuerLocal(t *testing.T, run func(*testing.T, ...string) (string, error)) {
	t.Helper()
	f := newIssuerLocalFixture(t)
	exerciseIssuerLocalFixture(t, f, run)
}

func exerciseIssuerLocalFixture(t *testing.T, f issuerLocalFixture, run func(*testing.T, ...string) (string, error)) {
	t.Helper()
	before := inventoryCLIHash(t, f.dir)
	_, err := run(t, f.importArgs()...)
	require.Error(t, err, "a chain cannot approve its own anchor")
	require.Equal(t, before, inventoryCLIHash(t, f.dir))
	csr, err := run(t, append([]string{"initial-csr"}, f.flags()...)...)
	require.NoError(t, err)
	block, rest := pem.Decode([]byte(csr))
	require.NotNil(t, block)
	require.Empty(t, rest)
	require.Equal(t, f.csr, block.Bytes)
	require.Equal(t, before, inventoryCLIHash(t, f.dir))
	csrJSON, err := run(t, append(append([]string{"initial-csr"}, f.flags()...), "--json")...)
	require.NoError(t, err)
	var csrResult struct {
		Authority string `json:"authority"`
		Attempt   string `json:"attempt"`
		SHA256    string `json:"sha256"`
		CSR       string `json:"csr"`
	}
	require.NoError(t, json.Unmarshal([]byte(csrJSON), &csrResult))
	require.Equal(t, f.cfg.Site.Authority.String(), csrResult.Authority)
	require.Equal(t, f.cfg.Site.Attempt.String(), csrResult.Attempt)
	require.Equal(t, inventoryHex(sha256.Sum256(f.csr)), csrResult.SHA256)
	require.Equal(t, csr, csrResult.CSR)
	require.Equal(t, before, inventoryCLIHash(t, f.dir))
	out, err := run(t, append(f.trust(), "--json")...)
	require.NoError(t, err)
	var trusted issuerArchiveResult
	require.NoError(t, json.Unmarshal([]byte(out), &trusted))
	require.Equal(t, f.cfg.Site.Authority.String(), trusted.Authority)
	require.Equal(t, inventoryHex(sha256.Sum256(f.anchor)), trusted.Anchor)
	require.Empty(t, trusted.Generation)
	out, err = run(t, append(f.importArgs(), "--json")...)
	require.NoError(t, err)
	var imported issuerArchiveResult
	require.NoError(t, json.Unmarshal([]byte(out), &imported))
	require.Equal(t, f.generation.String(), imported.Generation)
	require.Equal(t, inventoryHex(sha256.Sum256(f.issuer)), imported.Version)
	// Re-reading or re-archiving the exact public result never signs a CSR.
	again, err := run(t, append(f.importArgs(), "--json")...)
	require.NoError(t, err)
	require.Equal(t, out, again)
	s, err := registry.Open(f.dir, f.cfg)
	require.NoError(t, err)
	chainHash, err := issuerParseDigest(imported.Chain)
	require.NoError(t, err)
	path := registry.Path{Generation: f.generation, Version: sha256.Sum256(f.issuer), Chain: chainHash}
	chain, err := s.LoadPath(path)
	require.NoError(t, err)
	expected := [][]byte{f.anchor, f.issuer}
	if bytes.Equal(f.anchor, f.issuer) {
		expected = expected[:1]
	}
	require.Equal(t, expected, chain.DER)
	require.Equal(t, f.cfg.Site.KeyPlan, chain.KeyRef)
	revision, err := s.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, registry.Revision{Number: f.cfg.Revision}, revision, "archiving must not activate an issuer")
	saved, err := s.InitialCSR()
	require.NoError(t, err)
	require.Equal(t, f.csr, saved)
	require.NoError(t, s.Close())
	text, err := run(t, f.trust()...)
	require.NoError(t, err)
	require.Contains(t, text, "No issuer activation")
}

func TestIssuerLocalRefusals(t *testing.T) {
	f := newIssuerLocalFixture(t)
	_, err := runIssuerLocal(t, nil, f.trust()...)
	require.NoError(t, err)
	_, foreignConfig, _ := inventoryCLISite(t)
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	wrongRoot := inventoryCA(t, wrongKey, nil, nil, 3, time.Now())
	badChain := f.write(t, f.anchor, wrongRoot.Raw)
	change := func(args []string, flag, value string) []string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag {
				args[i+1] = value
				return args
			}
		}
		t.Fatalf("missing fixture flag %s", flag)
		return nil
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"fingerprint", []string{"trust", f.anchorFile, "--fingerprint", strings.Repeat("a", 64)}},
		{"key-reference", change(f.importArgs()[:len(f.importArgs())-len(f.flags())], "--key-ref", strings.Repeat("b", 64))},
		{"generation", change(f.importArgs()[:len(f.importArgs())-len(f.flags())], "--generation", uuid.NewString())},
		{"foreign-chain", []string{"import", badChain, "--generation", f.generation.String(), "--key-ref", inventoryHex(f.cfg.Site.KeyPlan), "--anchor", inventoryHex(sha256.Sum256(f.anchor))}},
		{"chain-order", []string{"import", f.write(t, f.issuer, f.anchor), "--generation", f.generation.String(), "--key-ref", inventoryHex(f.cfg.Site.KeyPlan), "--anchor", inventoryHex(sha256.Sum256(f.anchor))}},
		{"foreign-config", []string{"initial-csr", "--registry-config", foreignConfig}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := inventoryCLIHash(t, f.dir)
			args := append(append([]string{}, tc.args...), f.flags()...)
			if tc.name == "foreign-config" {
				args = change(append([]string{"initial-csr"}, f.flags()...), "--registry-config", foreignConfig)
			}
			_, err := runIssuerLocal(t, nil, args...)
			require.Error(t, err)
			require.Equal(t, before, inventoryCLIHash(t, f.dir))
		})
	}
	for _, args := range [][]string{
		{"initial-csr", "--registry-dir", f.dir, "--registry-config", f.config},
		{"initial-csr", "unexpected"}, {"trust"}, {"import"},
		{"initial-csr", "--offline", "--registry-dir", filepath.Join(t.TempDir(), "absent"), "--registry-config", f.config},
	} {
		_, err := runIssuerLocal(t, nil, args...)
		require.Error(t, err)
	}
}

func TestIssuerLocalInputRefusals(t *testing.T) {
	f := newIssuerLocalFixture(t)
	valid, err := os.ReadFile(f.anchorFile)
	require.NoError(t, err)
	for _, raw := range [][]byte{
		append([]byte("private-marker"), valid...), append(bytes.Clone(valid), []byte("private-marker")...),
		[]byte("-----BEGIN PRIVATE KEY-----\nprivate-marker\n-----END PRIVATE KEY-----"),
		append([]byte("-----BEGIN CERTIFICATE-----\ninvalid\n"), valid...),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"X": "private-marker"}, Bytes: f.anchor}),
		bytes.Repeat([]byte("x"), composite.MaxTransportPEMBundleBytes+1),
	} {
		path := filepath.Join(t.TempDir(), "input")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		_, err := issuerReadCertificates(path, 1)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "private-marker")
	}
	_, err = issuerReadCertificates(f.chainFile, 1)
	require.Error(t, err)
	_, err = issuerReadFile(t.TempDir(), 1024)
	require.Error(t, err)
	for _, value := range []string{"", strings.Repeat("0", 64), strings.Repeat("A", 64), "private-marker"} {
		_, err := issuerParseDigest(value)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "private-marker")
	}
}

func TestIssuerLocalOwnerExclusion(t *testing.T) {
	f := newIssuerLocalFixture(t)
	s, err := registry.Open(f.dir, f.cfg)
	require.NoError(t, err)
	for _, args := range [][]string{f.trust(), f.importArgs(), append([]string{"initial-csr"}, f.flags()...)} {
		_, err := runIssuerLocal(t, nil, args...)
		require.ErrorIs(t, err, registry.ErrBusy)
	}
	require.NoError(t, s.Close())
	_, err = runIssuerLocal(t, nil, f.trust()...)
	require.NoError(t, err)
}

type issuerBrokenOutput struct{}

func (issuerBrokenOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestIssuerLocalOutputFailure(t *testing.T) {
	f := newIssuerLocalFixture(t)
	_, err := runIssuerLocal(t, issuerBrokenOutput{}, f.trust()...)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	// The durable anchor is still available after a response/output failure.
	_, err = runIssuerLocal(t, nil, f.importArgs()...)
	require.NoError(t, err)
	_, err = runIssuerLocal(t, issuerBrokenOutput{}, append([]string{"initial-csr"}, f.flags()...)...)
	require.True(t, errors.Is(err, io.ErrClosedPipe))
}
