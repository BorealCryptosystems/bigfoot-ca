// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRoutedCertificateOutputFailure(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	f := newRevocationProfileFixture(t, "", false, revocationFixtureOptions{SubjectTemplate: &config.ASN1DN{}})
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "subject.crt"), filepath.Join(dir, "subject.key")
	serviceRoot, err := os.ReadFile(f.root)
	require.NoError(t, err)
	holderRoot, err := os.ReadFile(f.holderRoot)
	require.NoError(t, err)
	trust := filepath.Join(dir, "trust.pem")
	require.NoError(t, os.WriteFile(trust, append(serviceRoot, holderRoot...), 0600))
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	t.Cleanup(func() { _ = writer.Close() })
	ctx, stop := context.WithTimeout(t.Context(), 300*time.Second)
	defer stop()
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{
		"jti": uuid.NewString(), "iss": "witness", "sub": "output-failure.example",
		"aud": "https://127.0.0.1/1.0/sign", "iat": now, "nbf": now - 1, "exp": now + 120,
		"sans": []string{"output-failure.example"},
	})
	require.NoError(t, err)
	signed, err := f.client.signer.Sign(claims)
	require.NoError(t, err)
	ott, err := signed.CompactSerialize()
	require.NoError(t, err)
	command := exec.CommandContext(ctx, binary, "ca", "certificate", "--ca-url=https://"+f.config.Address,
		"--root="+trust, "--kty=EC", "--token="+ott,
		"output-failure.example", cert, key)
	command.Stdout = writer
	var diagnostics bytes.Buffer
	command.Stderr = &diagnostics
	err = command.Run()
	require.NoError(t, ctx.Err())
	require.Error(t, err)
	secret, readErr := os.ReadFile(f.password)
	require.NoError(t, readErr)
	defer clear(secret)
	require.False(t, bytes.Contains(diagnostics.Bytes(), secret), "credential leaked")
	require.False(t, bytes.Contains(diagnostics.Bytes(), []byte(ott)), "token leaked")
	require.Equal(t, int64(1), f.issuancePosts.Load(), "one mutation despite failed output: %s", diagnostics.String())
	chain, err := pemutil.ReadCertificateBundle(cert)
	require.NoError(t, err)
	require.Len(t, chain, 2)
	stored, err := f.store.ByLeaf(chain[0].Raw)
	require.NoError(t, err)
	require.NotEqual(t, uuid.Nil, stored.ID)
	// A closed stdout can terminate the process with SIGPIPE. Both files must
	// already exist; neither a printable diagnostic nor another POST is required.
	private, err := pemutil.Read(key)
	require.NoError(t, err, "issued certificate must retain its private key before reporting")
	signer, ok := private.(crypto.Signer)
	require.True(t, ok)
	spki, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)
	require.Equal(t, chain[0].RawSubjectPublicKeyInfo, spki)
}

func TestRoutedLifecycleReferences(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	pair, err := composite.MLDSA44Ed25519.Name()
	require.NoError(t, err)
	for _, profile := range []string{"ECDSA", "ML-DSA-65", pair, "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f"} {
		t.Run(profile, func(t *testing.T) {
			selected, kind := profile, profile
			if profile == "ECDSA" {
				selected, kind = "", "EC"
			}
			f := newRevocationProfileFixture(t, selected, true, revocationFixtureOptions{AllowRekey: true, SubjectTemplate: &config.ASN1DN{}})
			dir := t.TempDir()
			cert, key := filepath.Join(dir, "subject.crt"), filepath.Join(dir, "subject.key")
			common := []string{"--ca-url=https://" + f.config.Address, "--root=" + f.root, "--ca-root=" + f.holderRoot, "--password-file=" + f.password}
			secret, err := os.ReadFile(f.password)
			require.NoError(t, err)
			defer clear(secret)
			run := func(operation string, wantFailure bool, args ...string) []byte {
				t.Helper()
				ctx, stop := context.WithTimeout(t.Context(), 300*time.Second)
				defer stop()
				command := append([]string{"ca", operation}, common...)
				command = append(command, args...)
				before := f.issuancePosts.Load()
				out, err := exec.CommandContext(ctx, binary, command...).CombinedOutput()
				require.NoError(t, ctx.Err())
				require.False(t, bytes.Contains(out, secret), "credential leaked")
				if wantFailure {
					require.Error(t, err)
				} else {
					require.NoError(t, err, "CLI %s: %s", operation, out)
				}
				require.Equal(t, before+1, f.issuancePosts.Load(), "one mutation per command")
				return out
			}
			readLeaf := func(path string) *x509.Certificate {
				t.Helper()
				chain, err := pemutil.ReadCertificateBundle(path)
				require.NoError(t, err)
				require.Len(t, chain, 2)
				return chain[0]
			}
			out := run("certificate", false, "--kty="+kind, "--provisioner=witness", "--provisioner-password-file="+f.password, "lifecycle.example", cert, key)
			initial := readLeaf(cert)
			stored, err := f.store.ByLeaf(initial.Raw)
			require.NoError(t, err)
			require.Contains(t, string(out), "Issuance "+stored.ID.String()+".")
			if strings.Contains(profile, "SLH-DSA") {
				common = append(common, "--authority-id="+f.config.AuthorityConfig.AuthorityID, "--provisioner-id="+transitionID)
			}
			renewed := filepath.Join(dir, "renewed.crt")
			out = run("renew", false, "--out="+renewed, cert, key)
			leaf := readLeaf(renewed)
			renewal, err := f.store.ByLeaf(leaf.Raw)
			require.NoError(t, err)
			require.Equal(t, stored.ID, renewal.Request.Previous)
			require.Equal(t, initial.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo)
			require.Contains(t, string(out), "Issuance "+renewal.ID.String()+".")
			rekeyed, newKey := filepath.Join(dir, "rekeyed.crt"), filepath.Join(dir, "replacement.key")
			out = run("rekey", false, "--out-cert="+rekeyed, "--out-key="+newKey, renewed, key)
			leaf = readLeaf(rekeyed)
			replacement, err := f.store.ByLeaf(leaf.Raw)
			require.NoError(t, err)
			require.Equal(t, renewal.ID, replacement.Request.Previous)
			require.NotEqual(t, initial.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo)
			require.Contains(t, string(out), "Issuance "+replacement.ID.String()+".")
			// A real local reload failure happens after issuance and installation.
			// The operation must fail while retaining the new durable reference.
			failedReload := filepath.Join(dir, "failed-reload.crt")
			out = run("renew", true, "--out="+failedReload, "--exec="+filepath.Join(dir, "missing-reload-command"), rekeyed, newKey)
			leaf = readLeaf(failedReload)
			completed, err := f.store.ByLeaf(leaf.Raw)
			require.NoError(t, err)
			require.Equal(t, replacement.ID, completed.Request.Previous)
			require.Contains(t, string(out), completed.ID.String())
			require.Contains(t, string(out), "missing-reload-command")

		})
	}
}

func TestRoutedRenewWriteFailureReference(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	f := newRevocationClientFixture(t, true)
	key := transitionKey(t, false)
	leaf := f.client.issueWithKey(t, "write-failure.example", key, uuid.Nil, http.StatusCreated)
	dir := t.TempDir()
	cert, private := filepath.Join(dir, "holder.pem"), filepath.Join(dir, "holder.key")
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.issuer.Raw})...)
	require.NoError(t, os.WriteFile(cert, chain, 0600))
	_, err := pemutil.Serialize(key, pemutil.ToFile(private, 0600))
	require.NoError(t, err)
	serviceRoot, err := os.ReadFile(f.root)
	require.NoError(t, err)
	holderRoot, err := os.ReadFile(f.holderRoot)
	require.NoError(t, err)
	trust := filepath.Join(dir, "trust.pem")
	require.NoError(t, os.WriteFile(trust, append(serviceRoot, holderRoot...), 0600))
	ctx, stop := context.WithTimeout(t.Context(), 300*time.Second)
	defer stop()
	out, err := exec.CommandContext(ctx, binary, "ca", "renew", "--force", "--ca-url=https://"+f.config.Address,
		"--root="+trust, "--out="+dir, cert, private).CombinedOutput()
	require.NoError(t, ctx.Err())
	require.Error(t, err)
	require.Equal(t, int64(1), f.renewPosts.Load())
	matches := regexp.MustCompile(`Received issuance ([0-9a-f-]{36});`).FindAllSubmatch(out, -1)
	require.Len(t, matches, 1, "issued reference lost after local write failure: %s", out)
	id, err := uuid.Parse(string(matches[0][1]))
	require.NoError(t, err)
	stored, err := f.store.Issuance(id)
	require.NoError(t, err)
	require.Equal(t, leaf.id, stored.Request.Previous)
	require.Contains(t, string(out), "do not resubmit")
	current, err := os.ReadFile(cert)
	require.NoError(t, err)
	require.Equal(t, chain, current)
}
