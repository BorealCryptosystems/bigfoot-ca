// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build bigfoot_ra_faults

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestRoutedSLHSDKSignInterruption(t *testing.T) {
	exerciseSLHSignInterruption(t, "")
}

func TestRoutedSLHCLISignInterruption(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseSLHSignInterruption(t, binary)
}

// Only cancellation is injected: the authority, proof, signer and store are real.
// Each invocation makes one POST, then observes the durable state without replay.
func exerciseSLHSignInterruption(t *testing.T, binary string, issuer ...composite.Profile) {
	t.Helper()
	var issuerProfile composite.Profile
	if len(issuer) == 1 {
		issuerProfile = issuer[0]
	}
	for _, mode := range []slhdsa.Mode{slhdsa.Pure, slhdsa.Hash} {
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		require.NoError(t, err)
		t.Run(profile.String(), func(t *testing.T) {
			var point atomic.Value
			point.Store(racut.Point(""))
			var cuts atomic.Int64
			f := newRevocationProfileFixture(t, profile.String(), false, revocationFixtureOptions{
				X5C:             true,
				CompositeIssuer: issuerProfile,
				SubjectTemplate: &config.ASN1DN{},
				SigningContext: func(ctx context.Context) (context.Context, context.CancelFunc) {
					ctx, cancel := context.WithCancel(ctx)
					ctx = racut.With(ctx, func(at racut.Point) error {
						if at == point.Load().(racut.Point) {
							cuts.Add(1)
							cancel()
						}
						return nil
					})
					return ctx, cancel
				},
			})
			leaf, authKey, input := newSLHRevocationInput(t, f, profile)
			input.Issuer = "routed-x5c"
			input.Operation = "sign"
			input.Route = "x509.sign"
			input.PresentedDER = [][]byte{leaf.cert.Raw, leaf.issuer.Raw}
			client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
			require.NoError(t, err)
			defer client.CloseIdleConnections()
			for _, boundary := range []racut.Point{racut.NativeAllocated, racut.NativeIssued} {
				t.Run(string(boundary), func(t *testing.T) {
					key, err := slhdsa.GenerateKey(rand.Reader, profile)
					require.NoError(t, err)
					der, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
						Subject:  pkix.Name{CommonName: "slh-revoke.example"},
						DNSNames: []string{"slh-revoke.example"},
					}, key, input.DERLimits)
					require.NoError(t, err)
					encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
					digest := sha256.Sum256(der)
					input.Request, err = json.Marshal(map[string]any{
						"csr": string(encoded), "subject": "slh-revoke.example",
						"sans": []string{"slh-revoke.example"},
						"cnf":  map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(digest[:])},
					})
					require.NoError(t, err)
					point.Store(boundary)
					beforePosts, beforeCuts := f.issuancePosts.Load(), cuts.Load()
					var reference string
					if binary == "" {
						body, err := api.BuildSLHProofV1Envelope(input)
						require.NoError(t, err)
						response, err := client.SignWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
						require.Nil(t, response)
						var interrupted *IssuanceError
						require.ErrorAs(t, err, &interrupted)
						var status *errs.Error
						require.ErrorAs(t, err, &status)
						require.Equal(t, http.StatusServiceUnavailable, status.StatusCode())
						require.Contains(t, err.Error(), "Do not resubmit")
						reference = interrupted.IssuanceID
					} else {
						reference = interruptedSLHSignCLI(t, binary, f, leaf, authKey, encoded)
					}
					require.Equal(t, beforePosts+1, f.issuancePosts.Load())
					require.Equal(t, beforeCuts+1, cuts.Load())
					id, err := uuid.Parse(reference)
					require.NoError(t, err)
					require.NotEqual(t, uuid.Nil, id)
					reservation, err := f.store.Issuance(id)
					require.NoError(t, err)
					require.Equal(t, digest, reservation.Request.CSRHash)
					require.Equal(t, sha256.Sum256([]byte("routed-x5c")), reservation.Request.Provisioner)
					result, err := f.store.Receipt(id)
					if boundary == racut.NativeAllocated {
						require.ErrorIs(t, err, registry.ErrMissing)
					} else {
						require.NoError(t, err)
						require.Equal(t, id, result.ID)
						require.NoError(t, composite.CheckMixedIssuer(result.Leaf, leaf.issuer.Raw, input.DERLimits))
						require.Equal(t, sha256.Sum256(result.Leaf), result.Fingerprint)
					}
				})
			}
		})
	}
}

func interruptedSLHSignCLI(t *testing.T, binary string, f revocationClientFixture,
	leaf observedLeaf, key *slhdsa.PrivateKey, csr []byte,
) string {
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
	require.Contains(t, string(out), "Do not resubmit")
	match := regexp.MustCompile(`issuanceId=([0-9a-f-]{36})`).FindSubmatch(out)
	require.Len(t, match, 2, "CLI did not retain the reference: %s", out)
	_, err = os.Stat(certPath)
	require.ErrorIs(t, err, os.ErrNotExist)
	return string(match[1])
}
