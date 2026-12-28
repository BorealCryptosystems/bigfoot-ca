// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/stretchr/testify/require"
)

func exerciseCompositeX5CLifecycle(t *testing.T, f revocationClientFixture, client *Client, binary string,
	leaf, issuer *x509.Certificate, key *slhdsa.PrivateKey) {
	t.Helper()
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	initial, err := f.store.ByLeaf(leaf.Raw)
	require.NoError(t, err)
	input := api.SLHProofV1ClientInput{
		AuthenticationLeafDER: leaf.Raw, Signer: key, Issuer: "routed-x5c",
		AuthorityID: f.config.AuthorityConfig.AuthorityID, Method: http.MethodPost,
		Parameters: map[string]string{}, Policy: f.config.EffectiveSLHProofPolicy(), DERLimits: limits,
		Now: time.Now().UTC(), PresentedDER: [][]byte{leaf.Raw, issuer.Raw},
	}
	current := leaf
	previous := initial.ID
	var renewedKey *slhdsa.PrivateKey
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "current.crt"), filepath.Join(dir, "current.key")
	password, err := os.ReadFile(f.password)
	require.NoError(t, err)
	defer clear(password)
	if binary != "" {
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw})...)
		require.NoError(t, os.WriteFile(certPath, chain, 0600))
		_, err := pemutil.Serialize(key, pemutil.WithPassword(password), pemutil.ToFile(keyPath, 0600))
		require.NoError(t, err)
	}
	for _, operation := range []string{"renew", "rekey", "revoke"} {
		t.Run(operation, func(t *testing.T) {
			input.Operation, input.Route = operation, "x509."+operation
			input.AuthenticationLeafDER, input.PresentedDER = current.Raw, [][]byte{current.Raw, issuer.Raw}
			input.Request = json.RawMessage("{}")
			if operation == "rekey" && binary == "" {
				renewedKey, err = slhdsa.GenerateKey(rand.Reader, key.Profile())
				require.NoError(t, err)
				der, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
					Subject: current.Subject, DNSNames: current.DNSNames,
				}, renewedKey, limits)
				require.NoError(t, err)
				input.Request, err = json.Marshal(map[string]string{"csr": cyclePEM(der)})
				require.NoError(t, err)
			}
			before := f.issuancePosts.Load()
			if operation == "revoke" {
				before = f.posts.Load()
				input.Request, err = json.Marshal(map[string]any{"issuanceId": previous.String(), "serial": current.SerialNumber.String(), "passive": true})
				require.NoError(t, err)
			}
			if binary == "" {
				body, err := api.BuildSLHProofV1Envelope(input)
				require.NoError(t, err)
				var response *api.SignResponse
				switch operation {
				case "renew":
					response, err = client.RenewWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
				case "rekey":
					response, err = client.RekeyWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
				case "revoke":
					result, err := client.RevokeWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
					require.NoError(t, err)
					require.Equal(t, previous.String(), result.IssuanceID)
					require.NotNil(t, result.Published)
					require.True(t, *result.Published)
				}
				require.NoError(t, err)
				if response != nil {
					current = response.ServerPEM.Certificate
					stored, err := f.store.ByLeaf(current.Raw)
					require.NoError(t, err)
					require.Equal(t, stored.ID.String(), response.IssuanceID)
				}
			} else {
				args := []string{"ca", operation, "--ca-url=" + f.client.base, "--root=" + f.root, "--ca-root=" + f.holderRoot,
					"--password-file=" + f.password, "--authority-id=" + f.config.AuthorityConfig.AuthorityID, "--provisioner-id=routed-x5c"}
				nextCert, nextKey := filepath.Join(dir, operation+".crt"), filepath.Join(dir, operation+".key")
				switch operation {
				case "renew":
					args = append(args, "--out="+nextCert, certPath, keyPath)
				case "rekey":
					args = append(args, "--out-cert="+nextCert, "--out-key="+nextKey, certPath, keyPath)
				case "revoke":
					args = append(args, "--cert="+certPath, "--key="+keyPath, "--issuance-id="+previous.String())
				}
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
				defer cancel()
				out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
				require.NoError(t, ctx.Err())
				require.False(t, bytes.Contains(out, password))
				require.NoError(t, err, "CLI %s: %s", operation, out)
				if operation != "revoke" {
					chain, err := pemutil.ReadCertificateBundle(nextCert)
					require.NoError(t, err)
					require.Len(t, chain, 2)
					current, certPath = chain[0], nextCert
					if operation == "rekey" {
						keyPath = nextKey
					}
				}
			}
			if operation == "revoke" {
				require.Equal(t, before+1, f.posts.Load())
				_, err := f.store.Revocation(previous)
				require.NoError(t, err)
				return
			}
			require.Equal(t, before+1, f.issuancePosts.Load())
			stored, err := f.store.ByLeaf(current.Raw)
			require.NoError(t, err)
			require.Equal(t, previous, stored.Request.Previous)
			require.NoError(t, composite.CheckMixedIssuer(current.Raw, issuer.Raw, limits))
			if operation == "renew" {
				require.Equal(t, leaf.RawSubjectPublicKeyInfo, current.RawSubjectPublicKeyInfo)
			} else {
				require.NotEqual(t, leaf.RawSubjectPublicKeyInfo, current.RawSubjectPublicKeyInfo)
				input.Signer = renewedKey
			}
			previous = stored.ID
		})
		if t.Failed() {
			return
		}
	}
}
