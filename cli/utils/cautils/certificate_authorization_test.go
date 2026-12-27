// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestCertificateAuthorization(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	keyPath := filepath.Join(t.TempDir(), "provisioner.json")
	encoded, err := json.Marshal(jose.JSONWebKey{Key: private, KeyID: "fixture", Algorithm: "EdDSA", Use: "sig"})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyPath, encoded, 0600))
	clear(encoded)
	previous := sharedContext
	t.Cleanup(func() { sharedContext = previous })
	sharedContext = flowContext{CertificateRequest: &x509.CertificateRequest{Raw: []byte("stale CSR")}}
	for _, choice := range []string{"", "d7a6fa32-b2f4-4408-923c-e901d8123a94"} {
		t.Run("selection="+choice, func(t *testing.T) {
			set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
			flags.IssuerGeneration.Apply(set)
			set.String("key", "", "")
			set.String("kty", "EC", "")
			set.String("curve", "P-256", "")
			args := []string{"--key=" + keyPath}
			var generation *string
			if choice != "" {
				generation = &choice
				args = append(args, "--issuer-generation="+choice)
			}
			require.NoError(t, set.Parse(args))
			ctx := cli.NewContext(cli.NewApp(), set, nil)
			flow, err := NewCertificateFlow(ctx)
			require.NoError(t, err)
			auth := deferredJWKCertificateToken{
				attributes: tokenAttrs{
					subject:         "bound.example",
					provisionerName: "fixture",
					audience:        "https://ca.example/sign",
				},
				generation: generation,
			}
			_, err = auth.Token(ctx, nil)
			require.ErrorContains(t, err, "exact CSR")
			request, key, err := flow.CreateAuthorizedSignRequest(ctx, auth)
			require.NoError(t, err)
			require.NotNil(t, key)
			require.NoError(t, request.CsrPEM.CheckSignature())
			require.Equal(t, []string{"bound.example"}, request.CsrPEM.DNSNames)
			require.Equal(t, generation, request.IssuerGeneration)
			parsed, err := jose.ParseSigned(request.OTT)
			require.NoError(t, err)
			var claims struct {
				Generation string            `json:"issuerGeneration"`
				CNF        map[string]string `json:"cnf"`
			}
			require.NoError(t, parsed.Claims(public, &claims))
			digest := sha256.Sum256(request.CsrPEM.Raw)
			require.Equal(t, base64.RawURLEncoding.EncodeToString(digest[:]), claims.CNF["x5rt#S256"])
			require.Equal(t, choice, claims.Generation)
			ready, err := flow.PrepareCertificateAuthorization(ctx, request.OTT, "bound.example", nil)
			require.NoError(t, err)
			template, err := ready.Template()
			require.NoError(t, err)
			require.Equal(t, "bound.example", template.Subject.CommonName)
			unchanged, err := ready.Token(ctx, request.CsrPEM.CertificateRequest)
			require.NoError(t, err)
			require.Equal(t, request.OTT, unchanged)
			wrong, err := flow.PrepareCertificateAuthorization(ctx, request.OTT, "other.example", nil)
			require.NoError(t, err)
			_, err = wrong.Template()
			require.ErrorContains(t, err, "do not match")
		})
	}
	flow := &CertificateFlow{}
	_, _, err = flow.CreateAuthorizedSignRequest(nil, nil)
	require.ErrorContains(t, err, "missing certificate authorization")
}
