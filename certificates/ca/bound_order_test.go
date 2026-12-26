// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"path"
	"testing"

	"github.com/smallstep/nosql"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

const boundProvisioner = "acme/bound"

func enableBoundOrders(t *testing.T, cfg *config.Config, listener net.Listener) string {
	t.Helper()
	cfg.ACMEAddress = listener.Addr().String()
	cfg.ACMEPublicURL = "https://" + cfg.ACMEAddress
	p := &provisioner.ACME{Type: "ACME", Name: "bound"}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, p)
	return p.GetID()
}

// The client keeps the account key in memory. Only the server can inspect
// the initial assignment. All client-facing reads are signed POST-as-GETs.
type boundOrder struct {
	client      *ACMEClient
	location    string
	provisioner string
}

func newBoundOrder(t *testing.T, instance *CA) boundOrder {
	t.Helper()
	return newProvisionerOrder(t, instance, boundProvisioner)
}
func newProvisionerOrder(t *testing.T, instance *CA, id string) boundOrder {
	t.Helper()
	cfg := instance.config
	ctx := t.Context()
	directory := instance.acmePublicURL + "/" + id + "/directory"
	register := func() *ACMEClient {
		client, err := NewACMEClientWithAccountAlgorithmContext(ctx, directory, nil, jose.ES256, WithRootFile(cfg.Root[0]))
		require.NoError(t, err)
		t.Cleanup(client.client.CloseIdleConnections)
		return client
	}
	client := register()
	// The SDK rejects a selector before sending it. Use the authenticated
	// request primitive here to exercise the server's independent refusal.
	bad := []byte(`{"identifiers":[{"type":"dns","value":"order.example.test"}],"issuerGeneration":""}`)
	resp, err := client.postSignedACMERequest(ctx, bad, client.dir.NewOrder, "", client.Key, true, withKid(client))
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, 400, resp.StatusCode)
	require.Empty(t, resp.Header.Get("Location"))
	created, err := client.NewTrackedOrderContext(ctx, []byte(`{"identifiers":[{"type":"dns","value":"order.example.test"}]}`))
	require.NoError(t, err)
	require.NotEmpty(t, created.ID)
	require.Equal(t, acme.StatusPending, created.Status)
	require.Nil(t, created.Assignment)
	other := register()
	require.NotEqual(t, client.AccountURL(), other.AccountURL())
	_, err = other.GetOrderContext(ctx, created.ID)
	var problem *acme.Error
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
	return boundOrder{client: client, location: created.ID, provisioner: id}
}

func (o boundOrder) check(t *testing.T, instance *CA, want registry.Assignment) {
	t.Helper()
	ctx := t.Context()
	order, err := o.client.GetOrderContext(ctx, o.location)
	require.NoError(t, err)
	require.Equal(t, acme.StatusPending, order.Status)
	require.Empty(t, order.CertificateURL)
	require.Nil(t, order.Assignment)
	require.Len(t, order.AuthorizationURLs, 1)
	require.Equal(t, []acme.Identifier{{Type: acme.DNS, Value: "order.example.test"}}, order.Identifiers)
	u, err := url.Parse(o.location)
	require.NoError(t, err)
	stored, err := instance.acmeDB.GetOrder(ctx, path.Base(u.Path))
	require.NoError(t, err)
	require.True(t, want.Valid())
	require.Equal(t, &want, stored.Assignment)
	require.Equal(t, o.provisioner, stored.ProvisionerID)
	require.Equal(t, path.Base(o.client.AccountURL()), stored.AccountID)
	require.Equal(t, order.Status, stored.Status)
	require.Empty(t, stored.CertificateID)
}

func (o *boundOrder) reopen(t *testing.T, instance *CA, want registry.Assignment) {
	t.Helper()
	previous := o.client.AccountURL()
	o.client.client.CloseIdleConnections()
	client, err := OpenACMEClientWithAccountKeyContext(t.Context(), instance.acmePublicURL+"/"+o.provisioner+"/directory",
		previous, o.client.Key, WithRootFile(instance.config.Root[0]))
	require.NoError(t, err)
	t.Cleanup(client.client.CloseIdleConnections)
	require.Equal(t, previous, client.AccountURL())
	o.client = client
	o.check(t, instance, want)
}

func (o boundOrder) checkFinalizeRefused(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	current, err := o.client.GetOrderContext(ctx, o.location)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"order.example.test"},
	}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	err = o.client.FinalizeOrderContext(ctx, current.FinalizeURL, csr)
	var problem *acme.Error
	require.ErrorAs(t, err, &problem)
	expected := "urn:ietf:params:acme:error:orderNotReady"
	if current.Status == acme.StatusReady {
		// The routed path is available, but this fixture grants no
		// certificate policy. It must fail before creating an intent.
		expected = "urn:ietf:params:acme:error:unauthorized"
	}
	require.Equal(t, expected, problem.Type)
}

// Exercise the listener with an actually ready order. A pending order
// alone would not distinguish an unavailable issuer from a missing proof.
func TestBoundOrderReadyRefusal(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	cfg.InsecureAddress = budgetListener(t).Addr().String()
	listener := budgetListener(t)
	provisionerID := enableBoundOrders(t, cfg, listener)
	f := activateIssuerListener(t, cfg, provisionerID)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	serveBudgetListener(t, instance, instance.acmeSrv, listener)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	o := newBoundOrder(t, instance)
	ctx := t.Context()
	db := instance.acmeDB.(*acmedb.DB)
	stored, err := db.GetOrder(ctx, path.Base(o.location))
	require.NoError(t, err)
	require.Equal(t, &f.assignment, stored.Assignment)
	az, err := db.GetAuthorization(ctx, stored.AuthorizationIDs[0])
	require.NoError(t, err)
	az.Status = acme.StatusValid
	require.NoError(t, db.UpdateValidatedAuthorization(ctx, az))
	ready, err := o.client.GetOrderContext(ctx, o.location)
	require.NoError(t, err)
	require.Equal(t, acme.StatusReady, ready.Status)
	before, err := db.GetOrder(ctx, stored.ID)
	require.NoError(t, err)
	require.NoError(t, db.CheckOrderMandate(ctx, before))
	require.EqualError(t, before.CheckSingleIssuerFinalization(nil), "issuer-bound finalization is unavailable")
	raw := instance.auth.GetDatabase().(nosql.DB)
	check := func() {
		t.Helper()
		for _, table := range []string{"acme_classic_finalization", "acme_slh_finalization", "acme_pop_trace", "acme_certs", "acme_serial_certs_index"} {
			rows, err := raw.List([]byte(table))
			require.NoError(t, err, table)
			require.Empty(t, rows, table)
		}
		ids, _, err := f.store.Entries(registry.ByAccount(sha256.Sum256([]byte(stored.AccountID))), 0, 1)
		require.NoError(t, err)
		require.Empty(t, ids)
	}
	check()
	o.checkFinalizeRefused(t)
	after, err := db.GetOrder(ctx, stored.ID)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Empty(t, after.CertificateID)
	check()
}

func TestBoundOrderListener(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	cfg.InsecureAddress = budgetListener(t).Addr().String()
	listener := budgetListener(t)
	provisionerID := enableBoundOrders(t, cfg, listener)
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, &provisioner.ACME{
		Type: "ACME", Name: "unassigned",
	}, &provisioner.ACME{Type: "ACME", Name: "legacy"})
	f := activateIssuerListener(t, cfg, provisionerID)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	serveBudgetListener(t, instance, instance.acmeSrv, listener)
	unassigned, err := NewACMEClientWithAccountAlgorithmContext(t.Context(), cfg.ACMEPublicURL+"/acme/unassigned/directory",
		nil, jose.ES256, WithRootFile(cfg.Root[0]))
	require.NoError(t, err)
	t.Cleanup(unassigned.client.CloseIdleConnections)
	_, err = unassigned.NewTrackedOrderContext(t.Context(), []byte(`{"identifiers":[{"type":"dns","value":"other.example.test"}]}`))
	var problem *GenericACMEProblemError
	require.ErrorAs(t, err, &problem)
	require.Equal(t, 401, problem.HTTPStatus)
	orders, err := instance.acmeDB.GetOrdersByAccountID(t.Context(), path.Base(unassigned.AccountURL()))
	require.NoError(t, err)
	require.Empty(t, orders)
	o := newBoundOrder(t, instance)
	o.check(t, instance, f.assignment)
	o.checkFinalizeRefused(t)
	legacy := newProvisionerOrder(t, instance, "acme/legacy")
	legacy.check(t, instance, f.assignment)
	next := f.switchOrderIssuer(t, provisionerID)
	legacy.check(t, instance, f.assignment)
	kept := next
	kept.Path = f.assignment.Path
	fixed := newProvisionerOrder(t, instance, "acme/legacy")
	fixed.check(t, instance, kept)
	o.check(t, instance, f.assignment)
	newer := newBoundOrder(t, instance)
	newer.check(t, instance, next)
	require.NoError(t, instance.Stop())

	// Reopen the same order store and HTTPS origin. The account URL must
	// resume without a new registration or an issuer selection.
	reopened, err := net.Listen("tcp4", cfg.ACMEAddress)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	restarted, err := New(cfg, WithQuiet(true), WithIssuerService(f.service))
	require.NoError(t, err)
	serveBudgetListener(t, restarted, restarted.acmeSrv, reopened)
	o.reopen(t, restarted, f.assignment)
	newer.reopen(t, restarted, next)
	legacy.reopen(t, restarted, f.assignment)
	fixed.reopen(t, restarted, kept)
}
