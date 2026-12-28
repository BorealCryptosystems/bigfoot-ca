// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestRoutedSLHBindingRefusal(t *testing.T) {
	exerciseSLHBindingRefusal(t, "")
}

func TestRoutedSLHCLIBindingRefusal(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseSLHBindingRefusal(t, binary)
}

func exerciseSLHBindingRefusal(t *testing.T, binary string) {
	t.Helper()
	for _, mode := range []slhdsa.Mode{slhdsa.Pure, slhdsa.Hash} {
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		require.NoError(t, err)
		t.Run(profile.String(), func(t *testing.T) {
			f := newRevocationProfileFixture(t, profile.String(), false, revocationFixtureOptions{
				X5C: true, UnboundX5C: true, SubjectTemplate: &config.ASN1DN{},
			})
			leaf, key, input := newSLHRevocationInput(t, f, profile)
			input.Issuer, input.Operation, input.Route = "routed-x5c", "sign", "x509.sign"
			input.PresentedDER = [][]byte{leaf.cert.Raw, leaf.issuer.Raw}
			der, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "slh-revoke.example"},
				DNSNames: []string{"slh-revoke.example"},
			}, key, input.DERLimits)
			require.NoError(t, err)
			csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
			digest := sha256.Sum256(der)
			input.Request, err = json.Marshal(map[string]any{
				"csr": string(csr), "subject": "slh-revoke.example", "sans": []string{"slh-revoke.example"},
				"cnf": map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(digest[:])},
			})
			require.NoError(t, err)
			limits := registry.InventoryLimits{MaxRows: 10000, MaxBytes: 16 << 20}
			before, err := f.store.Inventory(t.Context(), limits)
			require.NoError(t, err)
			posts := f.issuancePosts.Load()
			if binary == "" {
				client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
				require.NoError(t, err)
				defer client.CloseIdleConnections()
				body, err := api.BuildSLHProofV1Envelope(input)
				require.NoError(t, err)
				response, err := client.SignWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
				require.Nil(t, response)
				var status *errs.Error
				require.ErrorAs(t, err, &status)
				require.Equal(t, http.StatusForbidden, status.StatusCode())
				require.NotEmpty(t, strings.TrimSpace(err.Error()))
				var uncertain *IssuanceError
				require.False(t, errors.As(err, &uncertain))
			} else {
				refusedSLHBindingCLI(t, binary, f, leaf, key, csr)
			}
			require.Equal(t, posts+1, f.issuancePosts.Load())
			after, err := f.store.Inventory(t.Context(), limits)
			require.NoError(t, err)
			require.Equal(t, before.Issuances, after.Issuances)
		})
	}
}

func refusedSLHBindingCLI(t *testing.T, binary string, f revocationClientFixture,
	leaf observedLeaf, key *slhdsa.PrivateKey, csr []byte,
) {
	t.Helper()
	dir := t.TempDir()
	csrPath, certPath := filepath.Join(dir, "request.csr"), filepath.Join(dir, "issued.crt")
	authPath, keyPath := filepath.Join(dir, "auth.crt"), filepath.Join(dir, "auth.key")
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.issuer.Raw})...)
	require.NoError(t, os.WriteFile(authPath, chain, 0600))
	require.NoError(t, os.WriteFile(csrPath, csr, 0600))
	password, err := os.ReadFile(f.password)
	require.NoError(t, err)
	defer clear(password)
	_, err = pemutil.Serialize(key, pemutil.WithPassword(password), pemutil.ToFile(keyPath, 0600))
	require.NoError(t, err)
	args := []string{"ca", "sign", "--ca-url=" + f.client.base, "--root=" + f.root,
		"--ca-root=" + f.holderRoot, "--x5c-cert=" + authPath, "--x5c-key=" + keyPath,
		"--password-file=" + f.password, "--authority-id=" + f.config.AuthorityConfig.AuthorityID,
		"--provisioner-id=routed-x5c", csrPath, certPath}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
	require.NoError(t, ctx.Err())
	require.Error(t, err)
	require.False(t, bytes.Contains(out, password), "credential leaked")
	require.Contains(t, strings.ToLower(string(out)), "forbidden")
	require.NotContains(t, string(out), "issuanceId=")
	_, err = os.Stat(certPath)
	require.ErrorIs(t, err, os.ErrNotExist)
}
