// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestSelectedTokenOptions(t *testing.T) {
	const selected = "d7a6fa32-b2f4-4408-923c-e901d8123a94"
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "bound.example"}, DNSNames: []string{"bound.example"},
	}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	keyPath := filepath.Join(t.TempDir(), "provisioner.json")
	encoded, err := json.Marshal(jose.JSONWebKey{Key: key, KeyID: "fixture", Algorithm: "EdDSA", Use: "sig"})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyPath, encoded, 0600))
	clear(encoded)
	set := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
	flags.IssuerGeneration.Apply(set)
	flags.CertificatePopulation.Apply(set)
	set.String("key", "", "")
	require.NoError(t, set.Parse([]string{"--issuer-generation=" + selected, "--population=routers", "--key=" + keyPath}))
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	options, err := selectedTokenOptions(ctx, SignType, flowContext{CertificateRequest: csr})
	require.NoError(t, err)
	// A stale shared CSR must never override this call's explicit binding.
	previous := sharedContext
	t.Cleanup(func() { sharedContext = previous })
	sharedContext = flowContext{CertificateRequest: &x509.CertificateRequest{Raw: []byte("stale")}}
	encodedToken, err := generateJWKToken(ctx, nil, SignType, tokenAttrs{
		subject: "bound.example", provisionerName: "fixture", audience: "https://ca.example/sign", signingOptions: options,
	})
	require.NoError(t, err)
	parsed, err := jose.ParseSigned(encodedToken)
	require.NoError(t, err)
	var claims struct {
		Generation string            `json:"issuerGeneration"`
		Population string            `json:"population"`
		CNF        map[string]string `json:"cnf"`
		SANs       []string          `json:"sans"`
	}
	require.NoError(t, parsed.Claims(public, &claims))
	digest := sha256.Sum256(der)
	require.Equal(t, selected, claims.Generation)
	require.Equal(t, "routers", claims.Population)
	require.Equal(t, base64.RawURLEncoding.EncodeToString(digest[:]), claims.CNF["x5rt#S256"])
	require.Equal(t, []string{"bound.example"}, claims.SANs)
	_, err = selectedTokenOptions(ctx, SignType, flowContext{})
	require.ErrorContains(t, err, "exact CSR")
	_, err = selectedTokenOptions(ctx, SignType, flowContext{CertificateRequest: csr, ConfirmationFingerprint: "duplicate"})
	require.ErrorContains(t, err, "exactly one")
	_, err = selectedTokenOptions(ctx, SignType, flowContext{ConfirmationFingerprint: "invalid"})
	require.ErrorContains(t, err, "canonical SHA-256")
	_, err = selectedTokenOptions(ctx, SignType, flowContext{ConfirmationFingerprint: claims.CNF["x5rt#S256"] + "\r\n"})
	require.ErrorContains(t, err, "canonical SHA-256")
	_, err = selectedTokenOptions(ctx, SignType, flowContext{ConfirmationFingerprint: base64.RawURLEncoding.EncodeToString(digest[:])})
	require.NoError(t, err)
	for _, kind := range []int{RevokeType, RenewType, SSHUserSignType, SSHRekeyType} {
		_, err = selectedTokenOptions(ctx, kind, flowContext{CertificateRequest: csr})
		require.ErrorContains(t, err, "initial X.509")
	}
	flow, err := NewCertificateFlow(ctx, WithCertificateRequest(csr))
	require.NoError(t, err)
	other, err := NewCertificateFlow(ctx)
	require.NoError(t, err)
	require.Same(t, csr, flow.csr)
	require.Nil(t, other.csr)
}

func TestOfflineIssuerSelectionRefused(t *testing.T) {
	var offline *OfflineCA
	for _, value := range []string{"", "d7a6fa32-b2f4-4408-923c-e901d8123a94"} {
		request := &api.SignRequest{IssuerGeneration: &value}
		for _, sign := range []func(*api.SignRequest) (*api.SignResponse, error){offline.Sign, offline.SignComposite} {
			response, err := sign(request)
			require.Nil(t, response)
			require.ErrorContains(t, err, "online managed authority")
		}
	}
}
