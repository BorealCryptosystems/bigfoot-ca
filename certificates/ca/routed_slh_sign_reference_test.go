// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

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
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/stretchr/testify/require"
)

func TestRoutedSLHSignReferences(t *testing.T) {
	exerciseSLHSignReferences(t, "")
}

func TestRoutedSLHCLISignReferences(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseSLHSignReferences(t, binary)
}

func TestRoutedSLHSignRefusals(t *testing.T) {
	exerciseSLHSignRefusals(t, 0)
}

func exerciseSLHSignRefusals(t *testing.T, issuer composite.Profile) {
	t.Helper()
	for _, mode := range []slhdsa.Mode{slhdsa.Pure, slhdsa.Hash} {
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		require.NoError(t, err)
		t.Run(profile.String(), func(t *testing.T) {
			f := newRevocationProfileFixture(t, profile.String(), false, revocationFixtureOptions{
				X5C: true, SubjectTemplate: &config.ASN1DN{}, CompositeIssuer: issuer,
			})
			leaf, key, input := newSLHRevocationInput(t, f, profile)
			input.Issuer, input.Operation, input.Route = "routed-x5c", "sign", "x509.sign"
			input.PresentedDER = [][]byte{leaf.cert.Raw, leaf.issuer.Raw}
			request := func(key *slhdsa.PrivateKey) json.RawMessage {
				der, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
					Subject:  pkix.Name{CommonName: "slh-revoke.example"},
					DNSNames: []string{"slh-revoke.example"},
				}, key, input.DERLimits)
				require.NoError(t, err)
				digest := sha256.Sum256(der)
				encoded, err := json.Marshal(map[string]any{
					"csr":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
					"subject": "slh-revoke.example", "sans": []string{"slh-revoke.example"},
					"cnf": map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(digest[:])},
				})
				require.NoError(t, err)
				return encoded
			}
			input.Request = request(key)
			other, err := slhdsa.GenerateKey(rand.Reader, profile)
			require.NoError(t, err)
			otherRequest := request(other)
			client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
			require.NoError(t, err)
			defer client.CloseIdleConnections()
			limits := registry.InventoryLimits{MaxRows: 10000, MaxBytes: 16 << 20}
			before, err := f.store.Inventory(t.Context(), limits)
			require.NoError(t, err)
			for _, kind := range []string{"foreign-provisioner", "foreign-authority", "wrong-route", "changed-csr", "missing-proof"} {
				t.Run(kind, func(t *testing.T) {
					attempt := input
					want := http.StatusUnauthorized
					switch kind {
					case "foreign-provisioner":
						attempt.Issuer = "foreign-provisioner"
					case "foreign-authority":
						attempt.AuthorityID = "foreign-authority"
					case "wrong-route":
						attempt.Operation, attempt.Route = "renew", "x509.renew"
					}
					body, err := api.BuildSLHProofV1Envelope(attempt)
					require.NoError(t, err)
					if kind == "changed-csr" || kind == "missing-proof" {
						var envelope map[string]json.RawMessage
						require.NoError(t, json.Unmarshal(body, &envelope))
						if kind == "changed-csr" {
							envelope["request"] = otherRequest
						} else {
							delete(envelope, "proof")
							want = http.StatusBadRequest
						}
						body, err = json.Marshal(envelope)
						require.NoError(t, err)
					}
					posts := f.issuancePosts.Load()
					_, err = client.sendSLHProofV1(t.Context(), "/sign", body, 1<<20, 1<<20, http.StatusCreated)
					require.Equal(t, posts+1, f.issuancePosts.Load())
					var status *errs.Error
					require.ErrorAs(t, err, &status)
					require.Equal(t, want, status.StatusCode())
					var uncertain *IssuanceError
					require.False(t, errors.As(err, &uncertain), "pre-reservation refusal invented an issuance")
					after, err := f.store.Inventory(t.Context(), limits)
					require.NoError(t, err)
					require.Equal(t, before.Issuances, after.Issuances)
				})
			}
		})
	}
}

func exerciseSLHSignReferences(t *testing.T, binary string, compositeIssuer ...composite.Profile) {
	t.Helper()
	var issuer composite.Profile
	if len(compositeIssuer) == 1 {
		issuer = compositeIssuer[0]
	}
	for _, mode := range []slhdsa.Mode{slhdsa.Pure, slhdsa.Hash} {
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		require.NoError(t, err)
		t.Run(profile.String(), func(t *testing.T) {
			f := newRevocationProfileFixture(t, profile.String(), issuer != 0, revocationFixtureOptions{
				X5C:             true,
				CompositeIssuer: issuer,
				AllowRekey:      issuer != 0,
				Publish:         issuer != 0,
				SubjectTemplate: &config.ASN1DN{},
			})
			leaf, authKey, input := newSLHRevocationInput(t, f, profile)
			input.Issuer = "routed-x5c"
			input.Operation = "sign"
			input.Route = "x509.sign"
			client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
			require.NoError(t, err)
			defer client.CloseIdleConnections()
			for _, presentation := range []string{"presented", "reference"} {
				t.Run(presentation, func(t *testing.T) {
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
						"csr":     string(encoded),
						"subject": "slh-revoke.example",
						"sans":    []string{"slh-revoke.example"},
						"cnf":     map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(digest[:])},
					})
					require.NoError(t, err)
					input.PresentedDER = nil
					if presentation == "presented" {
						input.PresentedDER = [][]byte{leaf.cert.Raw, leaf.issuer.Raw}
					}
					before := f.issuancePosts.Load()
					var issued *x509.Certificate
					var reference string
					if binary == "" {
						body, err := api.BuildSLHProofV1Envelope(input)
						require.NoError(t, err)
						response, err := client.SignWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
						if err != nil {
							var status interface{ StatusCode() int }
							if errors.As(err, &status) {
								t.Logf("SLH sign failure: type %T, status %d", err, status.StatusCode())
							}
						}
						require.NoError(t, err)
						require.NotNil(t, response)
						issued = response.ServerPEM.Certificate
						reference = response.IssuanceID
						require.Equal(t, before+1, f.issuancePosts.Load())
						// An explicit replay is refused; the SDK never retries on its own.
						replayed, err := client.SignWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
						require.Nil(t, replayed)
						var refusal *errs.Error
						require.ErrorAs(t, err, &refusal)
						require.Equal(t, http.StatusUnauthorized, refusal.StatusCode())
						require.Equal(t, before+2, f.issuancePosts.Load())
					} else {
						dir := t.TempDir()
						csrPath, certPath := filepath.Join(dir, "request.csr"), filepath.Join(dir, "issued.crt")
						authPath, keyPath := filepath.Join(dir, "auth.crt"), filepath.Join(dir, "auth.key")
						chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.issuer.Raw})...)
						require.NoError(t, os.WriteFile(authPath, chain, 0600))
						require.NoError(t, os.WriteFile(csrPath, encoded, 0600))
						password, err := os.ReadFile(f.password)
						require.NoError(t, err)
						defer clear(password)
						_, err = pemutil.Serialize(authKey, pemutil.WithPassword(password), pemutil.ToFile(keyPath, 0600))
						require.NoError(t, err)
						args := []string{"ca", "sign", "--ca-url=" + f.client.base, "--root=" + f.root,
							"--ca-root=" + f.holderRoot, "--x5c-cert=" + authPath, "--x5c-key=" + keyPath,
							"--password-file=" + f.password, "--authority-id=" + f.config.AuthorityConfig.AuthorityID,
							"--provisioner-id=routed-x5c"}
						if presentation == "reference" {
							args = append(args, "--slh-proof-reference-only")
						}
						args = append(args, csrPath, certPath)
						ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
						defer cancel()
						out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
						require.NoError(t, ctx.Err())
						require.False(t, bytes.Contains(out, password), "credential leaked")
						require.NoError(t, err, "CLI: %s", out)
						require.Equal(t, before+1, f.issuancePosts.Load())
						certificates, err := pemutil.ReadCertificateBundle(certPath)
						require.NoError(t, err)
						require.Len(t, certificates, 2)
						issued = certificates[0]
						stored, err := f.store.ByLeaf(issued.Raw)
						require.NoError(t, err)
						reference = stored.ID.String()
						require.Contains(t, string(out), "Issuance "+reference+".")
					}
					require.NotNil(t, issued)
					stored, err := f.store.ByLeaf(issued.Raw)
					require.NoError(t, err)
					require.Equal(t, stored.ID.String(), reference)
					require.Equal(t, sha256.Sum256([]byte("routed-x5c")), stored.Request.Provisioner)
					require.Equal(t, digest, stored.Request.CSRHash)
					spki, err := slhdsa.MarshalSPKI(key.PublicKey())
					require.NoError(t, err)
					require.Equal(t, spki, issued.RawSubjectPublicKeyInfo)
					require.NoError(t, composite.CheckMixedIssuer(issued.Raw, leaf.issuer.Raw, input.DERLimits))
					if issuer != 0 && presentation == "presented" {
						exerciseCompositeX5CLifecycle(t, f, client, binary, issued, leaf.issuer, key)
					}
				})
			}
		})
	}
}
