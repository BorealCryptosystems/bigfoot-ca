// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/mandate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func testSSHSigningKey(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	defer clear(der)
	path := filepath.Join(t.TempDir(), "ssh.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600))
	return path
}

func indirectSCEP(t *testing.T) *provisioner.SCEP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "scep"}, KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return &provisioner.SCEP{ID: "adapter-scep", Type: "SCEP", Name: "device", ChallengePassword: rand.Text(),
		DecrypterCertificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		DecrypterKeyPEM:      pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})}
}

func (c transitionClient) sshIdentity(t *testing.T, csr *x509.CertificateRequest) api.SSHSignResponse {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	now := time.Now().Unix()
	const name = "user.example"
	claims := map[string]any{"iss": "witness", "sub": name, "jti": uuid.NewString(), "iat": now + 1, "nbf": now - 1, "exp": now + 120,
		"aud":  []string{"https://127.0.0.1/1.0/ssh/sign", "https://127.0.0.1/1.0/sign"},
		"step": map[string]any{"ssh": map[string]string{"certType": "user", "keyID": name}}}
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	signed, err := c.signer.Sign(payload)
	require.NoError(t, err)
	token, err := signed.CompactSerialize()
	require.NoError(t, err)
	body := map[string]any{"publicKey": key.Marshal(), "ott": token, "certType": "user", "keyID": name}
	if csr != nil {
		body["identityCSR"] = api.NewCertificateRequest(csr)
	}
	data, err := json.Marshal(body)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.base+"ssh/sign", bytes.NewReader(data))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, resp.Body.Close()) }()
	require.Equal(t, 201, resp.StatusCode)
	var out api.SSHSignResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	require.NotNil(t, out.Certificate.Certificate)
	require.Equal(t, key.Marshal(), out.Certificate.Certificate.Key.Marshal())
	return out
}

func TestRoutedIndirect(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	cfg.SSH = &config.SSHConfig{HostKey: testSSHSigningKey(t), UserKey: testSSHSigningKey(t)}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	ps := cfg.AuthorityConfig.Provisioners
	enabled := true
	ps[len(ps)-1].(*provisioner.JWK).Claims = &provisioner.Claims{EnableSSHCA: &enabled}
	p := indirectSCEP(t)
	cfg.AuthorityConfig.Provisioners = append(ps, p)
	first := makeTransitionIssuer(t, "indirect", cfg.InsecureAddress, false)
	f := transitionSite(t, first)
	guard := f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	id := first.spec.Path.Generation
	spec := registry.RevisionSpec{Issuers: []registry.IssuerSpec{first.spec}, Bindings: []registry.IssuerBinding{{Protocol: registry.ACME, Provisioner: boundProvisioner, Fixed: id}}}
	rules := listenerRules(spec.Issuers)
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	for _, provider := range []string{transitionID, p.GetID()} {
		spec.Bindings = append(spec.Bindings, registry.IssuerBinding{Protocol: registry.Native, Provisioner: provider, Fixed: id})
		scope := decision.Scope{Generation: id, Signer: first.spec.Profile, Protocol: decision.Native, Provisioner: provider, Population: "all", Subject: decision.Profile{Algorithm: first.spec.Profile, Usage: x509.KeyUsageDigitalSignature, Extended: mask}}
		rules.Certificates = append(rules.Certificates, decision.Policy{Scope: scope, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted})
		rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Self: true, Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}})
	}
	f.changeListener(t, spec, rules, []issuers.Source{first.source}, first.spec.CRLScope)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	a := newTransitionClient(t, cfg, roots, signer)
	auth := instance.auth
	direct, directErr := auth.GetX509Signer()
	require.Error(t, directErr)
	require.Nil(t, direct)
	csr, err := x509util.CreateCertificateRequest("user.example", []string{"user.example"}, transitionKey(t, false))
	require.NoError(t, err)
	t.Run("SSH", func(t *testing.T) {
		require.Empty(t, a.sshIdentity(t, nil).IdentityCertificate)
		response := a.sshIdentity(t, csr)
		require.Len(t, response.IdentityCertificate, 2)
		leaf := response.IdentityCertificate[0]
		require.NoError(t, leaf.CheckSignatureFrom(first.cert))
		receipt, err := f.store.ByLeaf(leaf.Raw)
		require.NoError(t, err)
		require.Equal(t, first.spec.Path, receipt.Request.Path)
	})
	t.Run("SCEP", func(t *testing.T) {
		ctx := provisioner.NewContextWithMethod(t.Context(), provisioner.SignMethod)
		transaction := uuid.NewString()
		_, err := p.ValidateChallenge(ctx, csr, rand.Text(), transaction)
		require.Error(t, err)
		_, err = p.ValidateChallenge(ctx, csr, p.ChallengePassword, transaction)
		require.NoError(t, err)
		options, err := p.AuthorizeSign(ctx, "")
		require.NoError(t, err)
		tpl, err := provisioner.TemplateOptions(p.GetOptions(), x509util.CreateTemplateData("user.example", []string{"user.example"}))
		require.NoError(t, err)
		options = append(options, tpl)
		run := func(in string, authorized bool) ([]*x509.Certificate, error) {
			local := ctx
			if authorized {
				local = mandate.AfterChallenge(ctx, csr.Raw, transaction)
			}
			bound := mandate.BindSCEP(local, csr.Raw, in, options)
			return auth.SignWithContext(bound, csr, provisioner.SignOptions{}, options...)
		}
		_, err = run(transaction, false)
		require.ErrorIs(t, err, authority.ErrRevisionRequired)
		_, err = run(uuid.NewString(), true)
		require.ErrorIs(t, err, authority.ErrRevisionRequired)
		chain, err := run(transaction, true)
		require.NoError(t, err)
		require.NoError(t, chain[0].CheckSignatureFrom(first.cert))
		receipt, err := f.store.ByLeaf(chain[0].Raw)
		require.NoError(t, err)
		require.Equal(t, first.spec.Path, receipt.Request.Path)
		_, err = run(transaction, true)
		require.Error(t, err)
	})
	t.Run("no-legacy-CAS", func(t *testing.T) {
		_, err := auth.SignWithContext(t.Context(), csr, provisioner.SignOptions{})
		require.ErrorIs(t, err, authority.ErrRevisionRequired)
		_, err = auth.PreparePreauthorizedSign()
		require.ErrorIs(t, err, authority.ErrRevisionRequired)
		_, err = auth.PrepareExternalSign()
		require.ErrorIs(t, err, authority.ErrRevisionRequired)
		_, err = auth.SignCompositeWithContext(t.Context(), casapi.X509Request{}, provisioner.SignOptions{})
		require.ErrorIs(t, err, authority.ErrRevisionRequired)
		_, err = auth.SignSLHWithContext(t.Context(), casapi.X509Request{}, provisioner.SignOptions{})
		require.ErrorIs(t, err, authority.ErrRevisionRequired)
	})
	t.Run("service-roles", func(t *testing.T) {
		head, err := f.store.CurrentRevision()
		require.NoError(t, err)
		decryption, _ := p.GetDecrypter()
		require.NotNil(t, decryption)
		device, err := identity.ParseSPKI(decryption.RawSubjectPublicKeyInfo)
		require.NoError(t, err)
		require.Error(t, guard.ReserveServiceRoles(t.Context(), f.store, head, device, nil, nil))
		issuer, err := identity.ParseSPKI(first.cert.RawSubjectPublicKeyInfo)
		require.NoError(t, err)
		require.Error(t, guard.ReserveServiceRoles(t.Context(), f.store, head, issuer, nil, nil))
		temp, err := identity.ParseSPKI(csr.RawSubjectPublicKeyInfo)
		require.NoError(t, err)
		require.Error(t, guard.ReserveServiceRoles(t.Context(), f.store, head, temp, nil, []identity.PublicKey{temp}))
		require.Error(t, guard.ReserveServiceRoles(t.Context(), f.store, registry.Revision{}, temp, nil, nil))
	})
}
