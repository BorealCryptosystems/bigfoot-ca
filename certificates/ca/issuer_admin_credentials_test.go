// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/stretchr/testify/require"
)

type issuerAdminTestOptions struct {
	population    func(operator, observer issuerAPIClient)
	merge         func(issuerAPIClient, transitionClient, observedLeaf)
	largeRevision bool
	largePolicy   bool
	profile       string
	loseResponse  bool
	acmePreview   *acmeProfilePreviewCase
}

func issuerProfileClient(t *testing.T, cfg *config.Config, subject, provisionerID, profile string) *AdminClient {
	t.Helper()
	parent, err := pemutil.ReadCertificate(cfg.IntermediateCert)
	require.NoError(t, err)
	issuer, err := pemutil.Read(cfg.IntermediateKey, pemutil.WithPassword([]byte(cfg.Password)))
	require.NoError(t, err)
	extension, err := (&provisioner.Extension{Type: provisioner.TypeJWK, Name: "witness"}).ToExtension()
	require.NoError(t, err)
	k := issuerAdminSigningKey(t, profile)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: subject},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{extension},
	}
	if public, ok := k.Public().(*slhdsa.PublicKey); ok {
		limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
		signer, ok := issuer.(crypto.Signer)
		require.True(t, ok)
		raw, err := composite.CreateSLHSubjectCertificateFromIssuer(tpl, parent.Raw, public, signer, limits)
		require.NoError(t, err)
		input := api.SLHProofV1ClientInput{
			AuthenticationLeafDER: raw, PresentedDER: [][]byte{raw, parent.Raw},
			Signer: k, Issuer: provisionerID, AuthorityID: cfg.AuthorityConfig.AuthorityID,
			Policy: cfg.EffectiveSLHProofPolicy(), DERLimits: limits,
		}
		client, err := NewAdminClient("https://"+cfg.Address, WithRootFile(cfg.Root[0]), WithAdminSLHProofV1(input))
		require.NoError(t, err)
		return client
	}
	raw, err := x509.CreateCertificate(rand.Reader, tpl, parent, k.Public(), issuer)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	client, err := NewAdminClient("https://"+cfg.Address, WithRootFile(cfg.Root[0]), WithAdminX5C([]*x509.Certificate{leaf, parent}, k, ""))
	require.NoError(t, err)
	return client
}

func issuerAdminSigningKey(t *testing.T, name string) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	switch name {
	case "":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ML-DSA-44":
		key, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML-DSA-65":
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML-DSA-87":
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	case "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f":
		mode := slhdsa.Pure
		if name == "HashSLH-DSA-SHA2-128f" {
			mode = slhdsa.Hash
		}
		profile, profileErr := slhdsa.ProfileFor(slhdsa.SHA2_128f, mode)
		require.NoError(t, profileErr)
		key, err = slhdsa.GenerateKey(rand.Reader, profile)
	default:
		t.Fatalf("unknown administrative test profile %s", name)
	}
	require.NoError(t, err)
	return key
}

func TestIssuerAdminMLDSACredentials(t *testing.T) {
	exerciseIssuerAdminCredentials(t, []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
}

func TestIssuerAdminSLHCredentials(t *testing.T) {
	exerciseIssuerAdminCredentials(t, []string{"SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f"})
}

func exerciseIssuerAdminCredentials(t *testing.T, profiles []string) {
	t.Helper()
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			for _, api := range []string{"SDK", "CLI"} {
				t.Run(api, func(t *testing.T) {
					cliBinary := ""
					if api == "CLI" {
						cliBinary = binary
					}
					exerciseIssuerAdministration(t, api == "SDK", cliBinary, issuerAdminTestOptions{profile: profile, loseResponse: true})
				})
			}
		})
	}
}

// Exercise scope rejection before any business GET and lookup by the persisted
// certificate thumbprint after a successful authenticated presentation.
func checkIssuerAdminSLHScopes(t *testing.T, client issuerAPIClient) {
	t.Helper()
	if !client.credentials.slhAdminProof {
		return
	}
	transport, ok := client.credentials.client.Client.Transport.(*slhAdminProofTransport)
	require.True(t, ok)
	for _, field := range []string{"authority", "provisioner"} {
		input := transport.input
		if field == "authority" {
			input.AuthorityID = "foreign-logical-authority"
		} else {
			input.Issuer = "foreign-provisioner"
		}
		foreign := client
		var err error
		foreign.credentials, err = NewAdminClient(client.base, WithRootFile(client.root), WithAdminSLHProofV1(input))
		require.NoError(t, err)
		before := client.requests.Load()
		foreign.callInterface(t, "GET", "/issuer-revisions/current", nil, 401)
		require.Equal(t, before, client.requests.Load(), "a rejected proof reached the business route")
	}
	input := transport.input
	input.PresentedDER = nil
	byReference := client
	var err error
	byReference.credentials, err = NewAdminClient(client.base, WithRootFile(client.root), WithAdminSLHProofV1(input))
	require.NoError(t, err)
	byReference.call(t, "GET", "/issuer-revisions/current", nil, 200)
}
