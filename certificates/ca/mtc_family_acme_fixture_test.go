// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

type mtcFamilyACMEFixture struct {
	runtime   *mtcFamilyRuntimeFixture
	store     *acmeNoSQL.DB
	auth      *authority.Authority
	gate      *mtcIssuerGate
	server    *httptest.Server
	client    *ACMEClient
	baseURL   string
	accountID string
	csr       *x509.CertificateRequest
}

func newMTCFamilyACMEFixture(t *testing.T, driver string) *mtcFamilyACMEFixture {
	t.Helper()
	return newMTCFamilyACMEFixtureConfigured(t, driver, false)
}

func newMTCFamilyACMEFixtureConfigured(t *testing.T, driver string, crl bool) *mtcFamilyACMEFixture {
	t.Helper()
	return newMTCFamilyACMEFixtureCapacity(t, driver, crl, 1)
}

func newMTCFamilyACMEFixtureCapacity(t *testing.T, driver string, crl bool, capacity uint64) *mtcFamilyACMEFixture {
	t.Helper()
	x := newMTCFamilyRuntimeFixtureCapacity(t, driver, capacity)
	cfg := mtcCATestConfig(t, t.TempDir())
	cfg.MTC, cfg.DB, cfg.AuthorityConfig = x.cfg.MTC, x.cfg.DB, x.cfg.AuthorityConfig
	cfg.MTC.Public, cfg.MTC.LDP = nil, nil
	cfg.CRL = nil
	if crl {
		configureMTCFamilyTestCRL(t, x, cfg)
	}
	a, err := authority.New(cfg, authority.WithDatabase(x.owner), authority.WithMTCRole())
	require.NoError(t, err)
	t.Cleanup(a.CloseForReload)
	store, err := acmeNoSQL.New(x.owner)
	require.NoError(t, err)
	require.NoError(t, store.BindMTCFamily(t.Context(), x.selector.family))
	x.selector.base.MaxOutstanding = 8
	x.selector.base.LandmarkRetry = time.Second
	gate, err := newMTCFamilyOrderGate(t.Context(), a, x.selector)
	require.NoError(t, err)
	gate.service.Store(&mtcGateContext{ctx: t.Context()})
	gate.active.Store(true)
	gate.maintenance.Store(true)
	t.Cleanup(func() { gate.service.Store(nil) })
	return serveMTCFamilyACMEFixture(t, x, store, a, gate)
}

func serveMTCFamilyACMEFixture(t *testing.T, x *mtcFamilyRuntimeFixture,
	store *acmeNoSQL.DB, a *authority.Authority, gate *mtcIssuerGate,
) *mtcFamilyACMEFixture {
	t.Helper()
	ctx := authority.NewContext(t.Context(), a)
	ctx = acme.NewContext(ctx, store, acme.NewClient(), acme.NewLinker("", "acme"), nil)
	ctx = acme.NewMTCOrderIssuerContext(ctx, gate)
	router := chi.NewRouter()
	router.Route("/acme", func(r chi.Router) { acmeAPI.Route(r) })
	server := httptest.NewUnstartedServer(router)
	server.Config.BaseContext = func(net.Listener) context.Context { return ctx }
	server.StartTLS()
	t.Cleanup(server.Close)
	base := server.URL + "/acme/mtc-test"
	client, err := NewACMEClient(base+"/directory", nil, WithTransport(server.Client().Transport))
	require.NoError(t, err)
	keyID, err := acme.KeyToID(client.Key)
	require.NoError(t, err)
	account, err := store.GetAccountByKeyID(t.Context(), keyID)
	require.NoError(t, err)
	require.NotEmpty(t, account.ID)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	raw, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{DNSNames: []string{"example.test"}}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(raw)
	require.NoError(t, err)
	return &mtcFamilyACMEFixture{
		runtime: x, store: store, auth: a, gate: gate, server: server,
		client: client, baseURL: base, csr: csr, accountID: account.ID,
	}
}

// Domain validation is an already satisfied input to these finalization tests.
// The authorization, order, account and all subsequent effects use real stores.
func (x *mtcFamilyACMEFixture) readyOrder(t *testing.T) *acme.Order {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	identifier := acme.Identifier{Type: acme.DNS, Value: "example.test"}
	authz := &acme.Authorization{
		AccountID: x.accountID, Identifier: identifier,
		Status: acme.StatusValid, ExpiresAt: now.Add(time.Hour),
	}
	require.NoError(t, x.store.CreateAuthorization(t.Context(), authz))
	order := &acme.Order{
		AccountID: x.accountID, ProvisionerID: x.runtime.options.ProvisionerID,
		Status: acme.StatusReady, ExpiresAt: now.Add(time.Hour),
		Identifiers: []acme.Identifier{identifier}, AuthorizationIDs: []string{authz.ID},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute),
	}
	require.NoError(t, x.store.CreateOrder(t.Context(), order))
	return order
}

// Certificate properties precede the leaf in the negotiated ACME bundle.
func mtcFamilyBundleLeaf(t *testing.T, bundle MTCBundle) []byte {
	t.Helper()
	properties, remainder := pem.Decode(bundle.PEM)
	require.NotNil(t, properties)
	require.Equal(t, "CERTIFICATE PROPERTIES", properties.Type)
	leaf, _ := pem.Decode(remainder)
	require.NotNil(t, leaf)
	require.Equal(t, "CERTIFICATE", leaf.Type)
	return leaf.Bytes
}
