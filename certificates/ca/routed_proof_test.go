// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"net/http"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type cyclePair struct {
	key *composite.PrivateKey
	alg gojose.SignatureAlgorithm
}

func (p cyclePair) Public() *gojose.JSONWebKey        { return nil }
func (p cyclePair) Algs() []gojose.SignatureAlgorithm { return []gojose.SignatureAlgorithm{p.alg} }
func (p cyclePair) SignPayload(data []byte, alg gojose.SignatureAlgorithm) ([]byte, error) {
	if alg != p.alg {
		return nil, errors.New("unexpected signature profile")
	}
	return p.key.Sign(data, nil)
}

func cyclePEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (c transitionClient) issueTyped(t *testing.T, name string, der []byte) observedLeaf {
	t.Helper()
	h := sha256.Sum256(der)
	claims := map[string]any{"cnf": map[string]string{"x5rt#S256": base64.RawURLEncoding.EncodeToString(h[:])}}
	data := c.post(t, "sign", name, claims, map[string]any{"csr": cyclePEM(der)}, 201)
	var out api.SignResponse
	require.NoError(t, json.Unmarshal(data, &out))
	require.Len(t, out.CertChainPEM, 2)
	return observedLeaf{id: uuid.MustParse(out.IssuanceID), name: name, cert: out.ServerPEM.Certificate, issuer: out.CaPEM.Certificate}
}

func pairEnvelope(t *testing.T, key *composite.PrivateKey, leaf observedLeaf, der []byte) []byte {
	t.Helper()
	alg, err := jose.CompositeSignatureAlgorithm(key.Profile())
	require.NoError(t, err)
	chain := []string{base64.StdEncoding.EncodeToString(leaf.cert.Raw), base64.StdEncoding.EncodeToString(leaf.issuer.Raw)}
	signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: alg, Key: cyclePair{key: key, alg: alg}}, new(gojose.SignerOptions).WithHeader("x5cInsecure", chain))
	require.NoError(t, err)
	now := time.Now().Unix()
	op := "renew"
	body := map[string]string{}
	claims := map[string]any{"iss": "step-ca-client/1.0", "sub": leaf.name, "nbf": now, "iat": now, "exp": now + 60, "jti": uuid.NewString()}
	if der != nil {
		op = "rekey"
		digest := sha256.Sum256(der)
		claims["csr_sha256"] = base64.RawURLEncoding.EncodeToString(digest[:])
		body["csr"] = cyclePEM(der)
	}
	claims["operation"] = op
	claims["aud"] = "https://127.0.0.1/" + op
	data, err := json.Marshal(claims)
	require.NoError(t, err)
	signed, err := signer.Sign(data)
	require.NoError(t, err)
	body["token"], err = signed.CompactSerialize()
	require.NoError(t, err)
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	return encoded
}

func TestRoutedProofHTTP(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	cfg.AuthorityConfig.AuthorityID = uuid.NewString()
	cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{Enabled: true}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	pairName, err := composite.MLDSA44Ed25519.Name()
	require.NoError(t, err)
	names := []string{pairName, "SLH-DSA-SHA2-128f"}
	ps := cfg.AuthorityConfig.Provisioners
	policy := ps[len(ps)-1].(*provisioner.JWK).SignaturePolicy
	policy.AllowedProfiles = append(policy.AllowedProfiles, names...)
	first := makeTransitionIssuer(t, "one", cfg.InsecureAddress, false)
	f := transitionSite(t, first)
	f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	rights := decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow}
	f.transitionRights(t, []transitionIssuer{first}, first.spec.CRLScope, rights, decision.Algorithm{Name: names[0]}, decision.Algorithm{Name: names[1]})
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	a := newTransitionClient(t, cfg, roots, signer)
	sdk, err := NewClient("https://"+cfg.Address, WithTransport(a.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	const name = "cycle.example"
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}
	check := func(t *testing.T, old, renewed, rekeyed observedLeaf) {
		t.Helper()
		require.Equal(t, old.cert.RawSubjectPublicKeyInfo, renewed.cert.RawSubjectPublicKeyInfo)
		require.NotEqual(t, old.cert.RawSubjectPublicKeyInfo, rekeyed.cert.RawSubjectPublicKeyInfo)
		for _, next := range []observedLeaf{renewed, rekeyed} {
			require.NoError(t, composite.CheckMixedIssuer(next.cert.Raw, first.cert.Raw, limits))
			r, err := f.store.ByLeaf(next.cert.Raw)
			require.NoError(t, err)
			require.Equal(t, old.id, r.Request.Previous)
			require.Equal(t, next.id, r.ID)
		}
	}
	t.Run("composite", func(t *testing.T) {
		key, err := composite.Generate(composite.MLDSA44Ed25519)
		require.NoError(t, err)
		der, err := composite.CreateCertificateRequest(template, key, limits)
		require.NoError(t, err)
		old := a.issueTyped(t, name, der)
		next, err := composite.Generate(key.Profile())
		require.NoError(t, err)
		replacement, err := composite.CreateCertificateRequest(template, next, limits)
		require.NoError(t, err)
		headers := http.Header{"Bigfoot-Proof": {"composite-x5c"}}
		a.successor(t, "renew", pairEnvelope(t, next, old, nil), headers, 401)
		for _, keepPQ := range []bool{true, false} {
			shared := sharedSubject(t, key, next, keepPQ, limits)
			partial, err := composite.CreateCertificateRequest(template, shared, limits)
			require.NoError(t, err)
			a.successor(t, "rekey", pairEnvelope(t, key, old, partial), headers, 403)
		}
		body := pairEnvelope(t, key, old, nil)
		renewed := a.successor(t, "renew", body, headers, 201)
		a.successor(t, "renew", body, headers, 401)
		a.successor(t, "rekey", pairEnvelope(t, key, old, der), headers, 403)
		rekeyed := a.successor(t, "rekey", pairEnvelope(t, key, old, replacement), headers, 201)
		check(t, old, renewed, rekeyed)
		t.Run("SDK", func(t *testing.T) {
			var envelope struct {
				Token string `json:"token"`
			}
			require.NoError(t, json.Unmarshal(pairEnvelope(t, key, renewed, nil), &envelope))
			headers := http.Header{
				"Bigfoot-Proof": {"composite-x5c"},
				"Authorization": {"Bearer " + envelope.Token},
			}
			a.successor(t, "renew", []byte(`{"unexpected":true}`), headers, 400)
			a.successor(t, "renew", []byte(`[]`), headers, 400)
			response, err := sdk.RenewWithCompositeProof(t.Context(), envelope.Token, 1<<20)
			require.NoError(t, err)
			checkSDKRenewal(t, response, renewed, f, limits)
			response, err = sdk.RenewWithCompositeProof(t.Context(), envelope.Token, 1<<20)
			require.Nil(t, response)
			var refused *errs.Error
			require.ErrorAs(t, err, &refused)
			require.Equal(t, http.StatusUnauthorized, refused.StatusCode())
			require.NotContains(t, err.Error(), envelope.Token)
		})
	})
	t.Run("SLH", func(t *testing.T) {
		profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
		require.NoError(t, err)
		key, err := slhdsa.GenerateKey(rand.Reader, profile)
		require.NoError(t, err)
		der, err := composite.CreateSLHCertificateRequest(template, key, limits)
		require.NoError(t, err)
		old := a.issueTyped(t, name, der)
		next, err := slhdsa.GenerateKey(rand.Reader, profile)
		require.NoError(t, err)
		replacement, err := composite.CreateSLHCertificateRequest(template, next, limits)
		require.NoError(t, err)
		headers := http.Header{"Content-Type": {api.SLHProofV1MediaType}}
		input := api.SLHProofV1ClientInput{AuthenticationLeafDER: old.cert.Raw, Signer: key, Issuer: transitionID, AuthorityID: cfg.AuthorityConfig.AuthorityID,
			Operation: "renew", Method: http.MethodPost, Route: "x509.renew", Parameters: map[string]string{}, Request: json.RawMessage("{}"), Policy: cfg.EffectiveSLHProofPolicy(), DERLimits: limits, Now: time.Now().UTC()}
		body, err := api.BuildSLHProofV1Envelope(input)
		require.NoError(t, err)
		a.successor(t, "rekey", body, headers, 401)
		renewed := a.successor(t, "renew", body, headers, 201)
		a.successor(t, "renew", body, headers, 401)
		input.PresentedDER = [][]byte{old.cert.Raw, old.issuer.Raw}
		input.Operation = "rekey"
		input.Route = "x509.rekey"
		input.Request, err = json.Marshal(map[string]string{"csr": cyclePEM(replacement)})
		require.NoError(t, err)
		body, err = api.BuildSLHProofV1Envelope(input)
		require.NoError(t, err)
		rekeyed := a.successor(t, "rekey", body, headers, 201)
		check(t, old, renewed, rekeyed)
		t.Run("SDK", func(t *testing.T) {
			input.AuthenticationLeafDER = renewed.cert.Raw
			input.PresentedDER = [][]byte{renewed.cert.Raw, renewed.issuer.Raw}
			input.Operation = "renew"
			input.Route = "x509.renew"
			input.Request = json.RawMessage("{}")
			body, err := api.BuildSLHProofV1Envelope(input)
			require.NoError(t, err)
			response, err := sdk.RenewWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
			require.NoError(t, err)
			checkSDKRenewal(t, response, renewed, f, limits)
			response, err = sdk.RenewWithSLHProofV1(t.Context(), body, 1<<20, 1<<20)
			require.Nil(t, response)
			var refused *errs.Error
			require.ErrorAs(t, err, &refused)
			require.Equal(t, http.StatusUnauthorized, refused.StatusCode())
			require.NotContains(t, err.Error(), string(body))
		})
	})
}

func checkSDKRenewal(t *testing.T, response *api.SignResponse, old observedLeaf, f issuerListenerFixture, limits composite.DERLimits) {
	t.Helper()
	require.NotNil(t, response)
	require.Len(t, response.CertChainPEM, 2)
	require.Equal(t, old.cert.RawSubjectPublicKeyInfo, response.ServerPEM.RawSubjectPublicKeyInfo)
	require.NoError(t, composite.CheckMixedIssuer(response.ServerPEM.Raw, response.CaPEM.Raw, limits))
	stored, err := f.store.ByLeaf(response.ServerPEM.Raw)
	require.NoError(t, err)
	require.Equal(t, old.id, stored.Request.Previous)
	require.Equal(t, stored.ID.String(), response.IssuanceID)
}

// For this fixed subject profile the PKCS#8 private octets end with
// the ML-DSA seed followed by the Ed25519 seed. Only ephemeral test
// subjects are used, never an issuer key or persistent key file.
func sharedSubject(t *testing.T, old, next *composite.PrivateKey, keepPQ bool, limits composite.DERLimits) *composite.PrivateKey {
	t.Helper()
	require.Equal(t, composite.MLDSA44Ed25519, old.Profile())
	require.Equal(t, old.Profile(), next.Profile())
	a, err := composite.MarshalPKCS8PrivateKey(old, limits)
	require.NoError(t, err)
	defer clear(a)
	b, err := composite.MarshalPKCS8PrivateKey(next, limits)
	require.NoError(t, err)
	defer clear(b)
	require.Equal(t, len(a), len(b))
	split := len(a) - ed25519.SeedSize
	if keepPQ {
		copy(b[split-mldsa.PrivateKeySize:split], a[split-mldsa.PrivateKeySize:split])
	} else {
		copy(b[split:], a[split:])
	}
	k, err := composite.ParsePKCS8PrivateKey(b, limits)
	require.NoError(t, err)
	t.Cleanup(k.Destroy)
	return k
}
