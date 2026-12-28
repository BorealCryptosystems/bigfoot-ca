// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestStandaloneX5CCompositeProof(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
	require.NoError(t, err)
	f := newRevocationProfileFixture(t, profile.String(), false)
	credential, _, input := newSLHRevocationInput(t, f, profile)
	e, path, password := makeCompositeIssuerMaterial(t, "standalone-composite", "127.0.0.1:1", composite.MLDSA44Ed25519)
	cfg := budgetAuthorityConfig(t)
	cfg.ServiceTLS = &config.ServiceTLSConfig{Cert: cfg.IntermediateCert, Key: cfg.IntermediateKey, Root: cfg.Root[0]}
	dir := t.TempDir()
	cfg.Root = []string{filepath.Join(dir, "root.crt")}
	cfg.IntermediateCert, cfg.IntermediateKey = filepath.Join(dir, "issuer.crt"), path
	require.NoError(t, os.WriteFile(cfg.Root[0], pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.parent.Raw}), 0600))
	require.NoError(t, os.WriteFile(cfg.IntermediateCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.cert.Raw}), 0600))
	cfg.AuthorityConfig.X509Profile, err = composite.MLDSA44Ed25519.Name()
	require.NoError(t, err)
	cfg.AuthorityConfig.AuthorityID = uuid.NewString()
	cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{Enabled: true}
	cfg.AuthorityConfig.Template = &config.ASN1DN{}
	credentialRoot, err := os.ReadFile(f.holderRoot)
	require.NoError(t, err)
	provider := &provisioner.X5C{Type: "X5C", Name: "standalone-proof", ID: "standalone-x5c", Roots: credentialRoot,
		SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: []string{profile.String()}},
	}
	cfg.AuthorityConfig.Provisioners = provisioner.List{provider}
	a, err := authority.NewEmbedded(authority.WithConfig(cfg), authority.WithPassword(password), authority.WithQuietInit())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, a.Shutdown()) })
	require.NoError(t, a.ConfigureSLHProofHTTP())
	subject, err := slhdsa.GenerateKey(rand.Reader, profile)
	require.NoError(t, err)
	der, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "slh-revoke.example"}, DNSNames: []string{"slh-revoke.example"},
	}, subject, input.DERLimits)
	require.NoError(t, err)
	input.Issuer, input.AuthorityID = provider.ID, cfg.AuthorityConfig.AuthorityID
	input.Operation, input.Route = "sign", "x509.sign"
	input.PresentedDER = [][]byte{credential.cert.Raw, credential.issuer.Raw}
	input.Request, err = json.Marshal(map[string]any{"csr": cyclePEM(der), "subject": "slh-revoke.example", "sans": []string{"slh-revoke.example"}})
	require.NoError(t, err)
	body, err := api.BuildSLHProofV1Envelope(input)
	require.NoError(t, err)
	r, err := http.NewRequest(http.MethodPost, "https://localhost/sign", bytes.NewReader(body))
	require.NoError(t, err)
	envelope, err := api.ReadSLHProofV1Envelope(r, cfg.EffectiveSLHProofPolicy())
	require.NoError(t, err)
	request := authority.SLHProofV1RenewRequest(envelope)
	chain, id, err := a.SignWithSLHProofV1Result(t.Context(), request)
	require.NoError(t, err)
	require.Equal(t, uuid.Nil, id, "unmanaged issuance must not invent a registry reference")
	require.Len(t, chain, 2)
	require.NoError(t, composite.CheckMixedIssuer(chain[0].RawDER(), e.cert.Raw, input.DERLimits))
	parsed, err := composite.ParseMixedCertificate(chain[0].RawDER(), input.DERLimits)
	require.NoError(t, err)
	spki, err := slhdsa.MarshalSPKI(subject.PublicKey())
	require.NoError(t, err)
	require.Equal(t, spki, parsed.RawSubjectPublicKeyInfo)
	_, _, err = a.SignWithSLHProofV1Result(t.Context(), request)
	var refusal *errs.Error
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, http.StatusUnauthorized, refusal.StatusCode())
	csr, err := casapi.ParseSLHRequest(der, input.DERLimits)
	require.NoError(t, err)
	// An active provisioner pointer is not a substitute for the verified proof.
	chain, err = a.SignCompositeWithContext(t.Context(), csr, provisioner.SignOptions{}, provider)
	require.Nil(t, chain)
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, http.StatusForbidden, refusal.StatusCode())
}
