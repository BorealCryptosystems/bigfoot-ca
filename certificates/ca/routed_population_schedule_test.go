// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// The standard library clock applies equally to token validation, template
// rendering, policy selection, the guard, the signer and CRL publication.
// No production clock setting or backdated request is needed.
func TestRoutedPopulationSchedule(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	// The fixture issues long-lived CRLs covering the entire schedule.
	// A background publication must not race an observation at the boundary.
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: 730 * 24 * time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	synctest.Test(t, func(t *testing.T) { runPopulationSchedule(t, cfg) })
}

func scheduleDate(iso string) time.Time {
	d, err := time.Parse(time.DateOnly, iso)
	if err != nil {
		panic(err)
	}
	return d
}

func runPopulationSchedule(t *testing.T, cfg *config.Config) {
	const day = 24 * time.Hour
	const name = "schedule.example"
	time.Sleep(time.Until(scheduleDate("2027-12-30")))
	signer := transitionSigner(t, cfg)
	ps := cfg.AuthorityConfig.Provisioners
	jwk := ps[len(ps)-1].(*provisioner.JWK)
	jwk.Claims = &provisioner.Claims{
		DefaultTLSDur: &provisioner.Duration{Duration: 730 * day},
		MaxTLSDur:     &provisioner.Duration{Duration: 731 * day},
	}
	issuer := func(label string, pq bool) transitionIssuer {
		return transitionIssuerWithValidity(t, label, cfg.InsecureAddress, transitionKey(t, pq), transitionKey(t, pq), 1500*day, 1000*day)
	}
	first, second := issuer("classic", false), issuer("pq", true)
	f := transitionSite(t, first)
	f.listLifetime = cfg.CRL.CacheDuration.Duration
	guard := f.openTransition(t, cfg, nil)
	rights := decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow}
	first.registerWithFreshness(t, f.store, uint64((1000*day)/time.Second))
	f.transitionRights(t, []transitionIssuer{first}, first.spec.CRLScope, rights, second.spec.Profile)
	second.registerWithFreshness(t, f.store, uint64((1000*day)/time.Second))
	f.transitionRights(t, []transitionIssuer{first, second}, second.spec.CRLScope, rights, first.spec.Profile, second.spec.Profile)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	defer func() { require.NoError(t, instance.Stop()) }()
	ctx := t.Context()
	classic := migrationGroup("stable", first, first, first.spec.Profile, first.spec.Profile)
	moving := migrationGroup("scheduled", first, second, first.spec.Profile, second.spec.Profile)
	moving.Policy.Windows[0].MaxSeconds = 0
	head, catalog, err := f.store.CertificateGroups()
	require.NoError(t, err)
	catalog.Groups = append(catalog.Groups, classic, moving)
	applyGroupChange(t, f.store, guard, registry.PopulationDraft{Base: head, Catalog: catalog, Action: "configure"})

	check := func(label string, leaf observedLeaf, from transitionIssuer, group registry.CertificateGroup, end time.Time) {
		t.Helper()
		now := time.Now().UTC()
		leaf.receipt(t, f.store, from)
		leaf.membership(t, f.store, group.ID, group.ID, group.ID)
		require.Equal(t, from.cert.Raw, leaf.issuer.Raw)
		require.NoError(t, leaf.cert.CheckSignatureFrom(from.cert))
		require.NoError(t, from.cert.CheckSignatureFrom(from.parent))
		require.Equal(t, []string{from.url}, leaf.cert.CRLDistributionPoints)
		require.Equal(t, now, leaf.cert.NotBefore)
		require.Equal(t, end, leaf.cert.NotAfter)
		t.Logf("%s at=%s group=%s issuer=%s notAfter=%s sha256=%x", label, now.Format(time.RFC3339), group.Name, from.cert.Subject.CommonName, end.Format(time.RFC3339), sha256.Sum256(leaf.cert.Raw))
	}
	issue := func(group registry.CertificateGroup, key crypto.Signer) observedLeaf {
		t.Helper()
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		}, key)
		require.NoError(t, err)
		csr, err := x509.ParseCertificateRequest(der)
		require.NoError(t, err)
		ott := sdkGroupToken(t, signer, name, der, nil, &group.Name)
		chain, id, err := instance.auth.SignRoutedWithPopulation(ctx, csr, provisioner.SignOptions{}, ott, nil, []string{group.Name})
		require.NoError(t, err)
		require.Len(t, chain, 2)
		return observedLeaf{id: id, name: name, cert: chain[0], issuer: chain[1]}
	}
	oldKey := transitionKey(t, false)
	var old [4]observedLeaf
	for i := range old {
		old[i] = issue(moving, oldKey)
		check("predecessor", old[i], first, moving, time.Now().UTC().Add(730*day))
	}
	head, catalog, err = f.store.CertificateGroups()
	require.NoError(t, err)
	g2 := second.spec.Path.Generation.String()
	jan, july, stop := scheduleDate("2028-01-01"), scheduleDate("2028-07-01"), scheduleDate("2029-01-01")
	deadline := scheduleDate("2029-01-31")
	moving.Policy = &decision.PopulationPolicy{
		Group: moving.ID.String(), Version: 2,
		Windows: []decision.Window{
			{
				ID: "enrol", Operation: decision.Issue, Allow: true, Generation: g2, Start: jan,
				Profiles: []decision.Algorithm{second.spec.Profile}, MaxSeconds: 365 * 86400,
			}, {
				ID: "old-issuer", Operation: decision.Renew, Allow: true, Generation: decision.PredecessorGeneration, End: july,
				Profiles: []decision.Algorithm{first.spec.Profile}, MaxSeconds: 90 * 86400, Deadline: scheduleDate("2028-09-30"),
			}, {
				ID: "new-issuer", Operation: decision.Renew, Allow: true, Generation: g2, Start: july, End: stop,
				Profiles: []decision.Algorithm{first.spec.Profile}, MaxSeconds: 60 * 86400, Deadline: deadline,
			}, {
				ID: "no-renew", Operation: decision.Renew, Start: stop,
			}, {
				ID: "early-rekey", Operation: decision.Rekey, Allow: true, Generation: g2, Start: july, End: stop,
				Profiles: []decision.Algorithm{second.spec.Profile}, MaxSeconds: 180 * 86400,
			}, {
				ID: "later-rekey", Operation: decision.Rekey, Allow: true, Generation: g2, Start: stop,
				Profiles: []decision.Algorithm{second.spec.Profile}, MaxSeconds: 365 * 86400,
			},
		},
	}
	for i, g := range catalog.Groups {
		if g.ID == moving.ID {
			catalog.Groups[i] = moving
		}
	}
	applyGroupChange(t, f.store, guard, registry.PopulationDraft{Base: head, Catalog: catalog, Action: "configure"})
	step := func(when time.Time) {
		t.Helper()
		time.Sleep(time.Until(when))
		require.Equal(t, when, f.store.PopulationTime())
		for _, e := range []transitionIssuer{first, second} {
			der, err := f.store.PublishedCRL(e.spec.CRLScope, when)
			require.NoError(t, err)
			crl, err := x509.ParseRevocationList(der)
			require.NoError(t, err)
			require.NoError(t, crl.CheckSignatureFrom(e.cert))
			require.Empty(t, crl.RevokedCertificateEntries)
		}
	}
	successor := func(prev observedLeaf, renew, allowed bool) observedLeaf {
		t.Helper()
		state := verifiedScheduleHolder(t, prev, oldKey, first.parent)
		var csr []byte
		if !renew {
			csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, transitionKey(t, true))
			require.NoError(t, err)
		}
		chain, id, err := instance.auth.RenewRoutedPeer(ctx, &state, csr)
		if !allowed {
			require.Nil(t, chain)
			require.Equal(t, uuid.Nil, id)
			var denied *errs.Error
			require.ErrorAs(t, err, &denied)
			require.Equal(t, 403, denied.Status)
			if renew {
				require.Equal(t, "OPERATION_DENIED", denied.Code)
				require.Contains(t, denied.Message(), second.spec.Profile.Name)
			} else {
				require.Equal(t, "NO_ACTIVE_WINDOW", denied.Code)
				require.Contains(t, denied.Message(), july.Format(time.RFC3339))
			}
			t.Logf("refused renew=%v at=%s reason=%s", renew, time.Now().UTC().Format(time.RFC3339), denied.Code)
			return observedLeaf{}
		}
		require.NoError(t, err)
		require.Len(t, chain, 2)
		leaf := observedLeaf{id: id, name: name, cert: chain[0], issuer: chain[1]}
		v, err := f.store.Issuance(id)
		require.NoError(t, err)
		require.Equal(t, prev.id, v.Request.Previous)
		require.Equal(t, renew, string(prev.cert.RawSubjectPublicKeyInfo) == string(leaf.cert.RawSubjectPublicKeyInfo))
		return leaf
	}
	step(jan)
	check("new", issue(moving, transitionKey(t, true)), second, moving, jan.Add(365*day))
	before := july.Add(-time.Second)
	step(before)
	check("renew", successor(old[0], true, true), first, moving, before.Add(90*day))
	successor(old[0], false, false)
	step(july)
	check("renew", successor(old[1], true, true), second, moving, july.Add(60*day))
	check("rekey", successor(old[1], false, true), second, moving, july.Add(180*day))
	step(scheduleDate("2028-12-20"))
	check("renew", successor(old[2], true, true), second, moving, deadline)
	step(stop)
	successor(old[3], true, false)
	check("rekey", successor(old[3], false, true), second, moving, stop.Add(365*day))
	check("classic", issue(classic, transitionKey(t, false)), first, classic, stop.Add(time.Hour))
	for _, l := range old {
		l.receipt(t, f.store, first)
		_, err := f.store.Revocation(l.id)
		require.ErrorIs(t, err, registry.ErrMissing)
	}
}

// Both peers use a real certificate with both EKUs and a completed TLS
// handshake. The authority receives only the authenticated server state.
func verifiedScheduleHolder(t *testing.T, l observedLeaf, key crypto.Signer, root *x509.Certificate) tls.ConnectionState {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(root)
	cert := tls.Certificate{Certificate: [][]byte{l.cert.Raw, l.issuer.Raw}, PrivateKey: key}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	server := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13})
	client := tls.Client(b, &tls.Config{Certificates: []tls.Certificate{cert}, ServerName: l.name, RootCAs: roots, MinVersion: tls.VersionTLS13})
	ch := make(chan error, 1)
	go func() { ch <- client.HandshakeContext(t.Context()) }()
	require.NoError(t, server.HandshakeContext(t.Context()))
	require.NoError(t, <-ch)
	return server.ConnectionState()
}
