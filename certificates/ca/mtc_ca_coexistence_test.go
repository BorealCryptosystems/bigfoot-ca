// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

type mtcCoexistingAuthority struct {
	fixture *mtcFamilyConfigurationFixture
	server  *CA
	client  *ACMEClient
	url     string
	der     []byte
	trust   certificate.Trust
	root    []byte
}

// Two separately configured authorities can use the same numeric serial/index.
// Their trust and revocation state must remain bound to their own CA identity.
func TestMTCDistinctCAIdentitiesWithIndependentCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_MTC_CLI_BIN")
	if binary == "" {
		t.Skip("integration test requires the real CLI binary")
	}
	a := startMTCIdentityForCoexistence(t, []byte{0x81, 0xfd, 0x59, 41})
	b := startMTCIdentityForCoexistence(t, []byte{0x81, 0xfd, 0x59, 42})
	aLeaf, err := x509.ParseCertificate(a.der)
	require.NoError(t, err)
	bLeaf, err := x509.ParseCertificate(b.der)
	require.NoError(t, err)
	require.Equal(t, uint64(1)<<48, aLeaf.SerialNumber.Uint64())
	require.Equal(t, aLeaf.SerialNumber, bLeaf.SerialNumber)
	require.NotEqual(t, a.trust.CAID, b.trust.CAID)
	require.NotEqual(t, a.trust.CAPublic.Bytes(), b.trust.CAPublic.Bytes())
	cli := mtcCLIInvocation{binary: binary, dir: t.TempDir()}
	aFile := cli.file(t, "a.der", a.der)
	bFile := cli.file(t, "b.der", b.der)
	aPolicy := a.writePolicy(t, cli, "a-policy.json")
	bPolicy := b.writePolicy(t, cli, "b-policy.json")
	runMTCFamilyClientCommand(t, cli, false, "verify-mtc", aFile, "--trust-policy", aPolicy)
	runMTCFamilyClientCommand(t, cli, false, "verify-mtc", bFile, "--trust-policy", bPolicy)
	runMTCFamilyClientCommand(t, cli, true, "verify-mtc", aFile, "--trust-policy", bPolicy)
	runMTCFamilyClientCommand(t, cli, true, "verify-mtc", bFile, "--trust-policy", aPolicy)

	// Both real CA instances remain live. Revoke A through its authenticated
	// ACME account; a colliding serial in B must not inherit that decision.
	require.NoError(t, a.client.RevokeMTCCertificateContext(t.Context(), a.der, nil))
	revoked, err := a.server.auth.IsRevoked(aLeaf.SerialNumber.String())
	require.NoError(t, err)
	require.True(t, revoked)
	revoked, err = b.server.auth.IsRevoked(bLeaf.SerialNumber.String())
	require.NoError(t, err)
	require.False(t, revoked)
	aPolicy = a.writePolicy(t, cli, "a-revoked-policy.json")
	bPolicy = b.writePolicy(t, cli, "b-unaffected-policy.json")
	runMTCFamilyClientCommand(t, cli, true, "verify-mtc", aFile, "--trust-policy", aPolicy)
	runMTCFamilyClientCommand(t, cli, false, "verify-mtc", bFile, "--trust-policy", bPolicy)
	for _, authority := range []*mtcCoexistingAuthority{a, b} {
		bundle, err := authority.client.FetchMTCBundleContext(t.Context(), authority.url, 1<<20)
		require.NoError(t, err)
		require.Equal(t, authority.der, mtcFamilyBundleLeaf(t, bundle), "historical retrieval must preserve the exact result")
		require.NoError(t, authority.server.MTCServiceError())
	}
}

func startMTCIdentityForCoexistence(t *testing.T, caID []byte) *mtcCoexistingAuthority {
	t.Helper()
	x := newMTCFamilyConfigurationIdentity(t, "bbolt", false, 8, caID)
	x.config.CRL.CacheDuration = &provisioner.Duration{Duration: 300 * time.Second}
	x.config.AuthorityConfig.Provisioners[0].(*provisioner.ACME).Claims = &provisioner.Claims{
		DefaultTLSDur: &provisioner.Duration{Duration: 10 * time.Minute},
	}
	instance, err := New(x.config, WithPassword([]byte("password")), WithLocalStoreInitialization(true),
		WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{x.identity}}))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	for _, listener := range x.reserved {
		require.NoError(t, listener.Close())
	}
	x.reserved = nil
	finished, stop := runMTCFamilyConfiguredCA(t, instance)
	t.Cleanup(stop)
	base := x.config.ACMEPublicURL + "/acme/mtc-test"
	client, err := NewACMEClient(base+"/directory", nil, WithTransport(x.public.Transport))
	require.NoError(t, err)
	store, ok := instance.acmeDB.(*acmeNoSQL.DB)
	require.True(t, ok)
	keyID, err := acme.KeyToID(client.Key)
	require.NoError(t, err)
	account, err := store.GetAccountByKeyID(t.Context(), keyID)
	require.NoError(t, err)
	orders := &mtcFamilyACMEFixture{runtime: &mtcFamilyRuntimeFixture{options: instance.mtc.options}, store: store, accountID: account.ID}
	// Authorized-name preconditions only; finalize, issuance, stores and
	// checkpoints use the ordinary configured application, not a fake server.
	order := orders.readyOrder(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"example.test"}}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)
	wire, err := client.FetchMTCOrderContext(t.Context(), base+"/order/"+order.ID, 65536)
	require.NoError(t, err)
	require.NoError(t, client.FinalizeMTCOrderContext(t.Context(), wire.FinalizeURL, csr))
	waitMTCFamilyService(t, finished, func() bool {
		require.NoError(t, instance.MTCServiceError())
		fresh, err := store.GetOrder(t.Context(), order.ID)
		require.NoError(t, err)
		require.NotEqual(t, acme.StatusInvalid, fresh.Status)
		order = fresh
		return fresh.Status == acme.StatusValid
	})
	url := base + "/certificate/" + order.CertificateID
	bundle, err := client.FetchMTCBundleContext(t.Context(), url, 1<<20)
	require.NoError(t, err)
	root, err := pemutil.ReadCertificate(x.config.Root[0])
	require.NoError(t, err)
	trust := instance.mtc.options.Runtime.Trust
	trust.Mode, trust.LogNumber = certificate.TrustPKIX, 1
	trust.Purpose, trust.DNSName = x509.ExtKeyUsageServerAuth, "example.test"
	trust.CACertificateDER = instance.mtc.options.CACertificateDER
	trust.Roots = x509.NewCertPool()
	trust.Roots.AddCert(root)
	trust.MaxChainCertificates, trust.MaxChainBytes = 3, 256<<10
	trust.MaxNameWork, trust.MaxPolicyWork = 10000, 10000
	trust.Revocation = certificate.RevocationCRLRequired
	trust.MaxCRLBytes, trust.MaxCRLEntries = 64<<10, 8
	return &mtcCoexistingAuthority{fixture: x, server: instance, client: client, url: url, der: mtcFamilyBundleLeaf(t, bundle), trust: trust, root: root.Raw}
}

func (a *mtcCoexistingAuthority) writePolicy(t *testing.T, cli mtcCLIInvocation, name string) string {
	t.Helper()
	status, crl, err := mtcFamilyHTTPRead(a.fixture.public, http.MethodGet, a.fixture.config.MTC.Public.CRLURL)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	list, err := x509.ParseRevocationList(crl)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(a.trust.CACertificateDER)
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(issuer))
	a.trust.CRLDER, a.trust.Now = crl, time.Now().UTC()
	policy, err := transport.EncodeTrustPolicy(a.trust, [][]byte{a.root})
	require.NoError(t, err)
	return cli.file(t, name, policy)
}
