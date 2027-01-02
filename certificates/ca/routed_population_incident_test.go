// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// Compare independently obtained leaf fingerprints with the inventory. The
// issuer itself uses P-256, so the ML-DSA control would also be selected if
// holder-key restrictions were confused with issuer or chain restrictions.
func TestRoutedPopulationIncident(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	pairName, err := composite.MLDSA44P256.Name()
	require.NoError(t, err)
	ps := cfg.AuthorityConfig.Provisioners
	p := ps[len(ps)-1].(*provisioner.JWK)
	p.SignaturePolicy.AllowedProfiles = append(p.SignaturePolicy.AllowedProfiles, pairName)
	const day = 24 * time.Hour
	p.Claims = &provisioner.Claims{
		DefaultTLSDur: &provisioner.Duration{Duration: 60 * day},
		MaxTLSDur:     &provisioner.Duration{Duration: 61 * day},
	}
	issuer := transitionIssuerWithValidity(t, "source", cfg.InsecureAddress, transitionKey(t, false), transitionKey(t, false), 120*day, time.Hour)
	root := filepath.Join(t.TempDir(), "holder.pem")
	require.NoError(t, os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.parent.Raw}), 0600))
	cfg.Root = append(cfg.Root, root)
	f := transitionSite(t, issuer)
	guard := f.openTransition(t, cfg, nil)
	issuer.register(t, f.store)
	pq, pair := decision.Algorithm{Name: "ML-DSA-65"}, decision.Algorithm{Name: pairName}
	f.transitionPolicy(t, []transitionIssuer{issuer}, issuer.spec.CRLScope, decision.Rights{Issue: decision.Allow, Renew: decision.Allow}, true, 0, pq, pair)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	transport := newTransitionClient(t, cfg, roots, signer)
	client, err := NewClient("https://"+cfg.Address, WithTransport(transport.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	classic := issuer.spec.Profile
	require.Equal(t, decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, classic)
	group := func(name string) registry.CertificateGroup {
		g := migrationGroup(name, issuer, issuer, classic, pq)
		g.Policy.Windows[0].Profiles = []decision.Algorithm{classic, pq, pair}
		g.Policy.Windows[0].MaxSeconds = 60 * 86400
		g.Policy.Windows[1].MaxSeconds = 60 * 86400
		return g
	}
	a, b := group("alpha"), group("beta")
	configure := func(grants []decision.Exemption, rules ...decision.Restriction) {
		t.Helper()
		head, c, err := f.store.CertificateGroups()
		require.NoError(t, err)
		if len(c.Groups) == 1 {
			c.Groups = append(c.Groups, a, b)
		}
		c.Restrictions = rules
		c.Exceptions = grants
		applyGroupChange(t, f.store, guard, registry.PopulationDraft{Action: "configure", Base: head, Catalog: c})
	}
	configure(nil)
	fp := func(der []byte) string { return fmt.Sprintf("%x", sha256.Sum256(der)) }
	const subject = "incident.example"
	key := transitionKey(t, false)
	left := transport.issueInGroup(t, subject, key, uuid.Nil, a.Name, 201)
	right := transport.issueInGroup(t, subject, key, uuid.Nil, b.Name, 201)
	control := transport.issueInGroup(t, subject, transitionKey(t, true), uuid.Nil, a.Name, 201)
	for _, l := range []observedLeaf{left, right, control} {
		require.NoError(t, l.cert.CheckSignatureFrom(issuer.cert))
	}
	require.NotEqual(t, fp(left.cert.Raw), fp(right.cert.Raw))
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	pairKey, err := composite.Generate(composite.MLDSA44P256)
	require.NoError(t, err)
	defer pairKey.Destroy()
	der, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: subject}, DNSNames: []string{subject},
	}, pairKey, limits)
	require.NoError(t, err)
	request := &api.SignRequest{
		CsrPEM: api.NewCertificateRequest(&x509.CertificateRequest{Raw: der}),
		OTT:    sdkGroupToken(t, signer, subject, der, nil, &b.Name), Population: &b.Name,
	}
	// A fixed generation still requires an exact population binding.
	// Template overrides are outside the signed CSR and cannot accompany it.
	request.TemplateData = []byte("{}")
	denied, err := client.SignCompositeWithLimit(t.Context(), request, 1<<20)
	require.Nil(t, denied)
	var forbidden *errs.Error
	require.ErrorAs(t, err, &forbidden)
	require.Equal(t, 403, forbidden.StatusCode())
	request.TemplateData = nil
	issued, err := client.SignCompositeWithLimit(t.Context(), request, 1<<20)
	require.NoError(t, err)
	require.NoError(t, composite.CheckMixedIssuer(issued.ServerPEM.Raw, issuer.cert.Raw, limits))
	expectedGroups := map[string]string{
		fp(left.cert.Raw): a.ID.String(), fp(right.cert.Raw): b.ID.String(), fp(issued.ServerPEM.Raw): b.ID.String(),
	}
	scan := func(at time.Time, want map[string][]string) {
		t.Helper()
		head, c, err := f.store.CertificateGroups()
		require.NoError(t, err)
		report := decision.NewExposureReport(at)
		for _, g := range c.Groups {
			require.NoError(t, report.ObserveGroup(g.ID.String(), c.Rules(g)))
		}
		require.NoError(t, f.store.WalkInventory(t.Context(), head, func(_ registry.CertificateMembership, row decision.InventoryRow) error {
			return report.Add(row)
		}))
		summary := report.Result(true)
		require.True(t, summary.Complete)
		require.Equal(t, len(expectedGroups)+1, summary.Total)
		require.Equal(t, 3, summary.DistinctKeys)
		require.Equal(t, len(want), summary.Exposed)
		rows, err := report.Page(0, 10)
		require.NoError(t, err)
		require.Len(t, rows, len(want))
		seen := map[string]bool{}
		for _, row := range rows {
			require.Contains(t, want, row.Thumbprint)
			require.False(t, seen[row.Thumbprint])
			seen[row.Thumbprint] = true
			require.Equal(t, expectedGroups[row.Thumbprint], row.Group)
			require.ElementsMatch(t, want[row.Thumbprint], row.Reasons)
			t.Logf("fingerprint=%s group=%s causes=%v", row.Thumbprint, row.Group, row.Reasons)
		}
		require.NotContains(t, seen, fp(control.cert.Raw))
	}
	at := f.store.PopulationTime().Truncate(time.Second)
	scan(at, nil)
	rule := decision.Restriction{
		ID: "p256", Version: 1, Author: "operator", Reason: "holder key review",
		State: decision.Restrict, Operations: []decision.Operation{decision.Issue},
		Roles: []decision.CryptoRole{decision.SubjectKey}, Profile: classic,
	}
	component := rule
	component.ID = "composite-component"
	component.Profile = decision.Algorithm{}
	component.Component = classic
	second := rule
	second.ID = "alpha-review"
	second.Group = a.ID.String()
	second.State = decision.Watch
	second.Start = at.Add(time.Minute)
	rule.Operations = []decision.Operation{decision.Issue, decision.Renew}
	rule.AllowException = true
	configure(nil, rule, component, second)
	expected := map[string][]string{
		fp(left.cert.Raw): {rule.ID}, fp(right.cert.Raw): {rule.ID}, fp(issued.ServerPEM.Raw): {component.ID},
	}
	scan(at, expected)
	expected[fp(left.cert.Raw)] = append(expected[fp(left.cert.Raw)], second.ID)
	scan(second.Start, expected)
	transport.issueInGroup(t, subject, key, uuid.Nil, a.Name, 403)
	request.OTT = sdkGroupToken(t, signer, subject, der, nil, &b.Name)
	refused, err := client.SignCompositeWithLimit(t.Context(), request, 1<<20)
	require.Nil(t, refused)
	require.ErrorAs(t, err, &forbidden)
	require.Equal(t, 403, forbidden.StatusCode())
	require.Equal(t, "ALGORITHM_RESTRICTED", forbidden.Code)
	scan(second.Start, expected)

	// The same subject and key as an authorized certificate do not confer
	// its grace period. Only the predecessor fingerprint can select it.
	holder := transport.holder(t, left, key)
	holder.deniedRenewal(t, "ALGORITHM_RESTRICTED")
	grant := decision.Exemption{
		ID: "short-grace", Version: 1, RestrictionID: rule.ID, TargetVersion: rule.Version,
		Author: "operator", Approver: "approver", Reason: "Limited holder renewal",
		Group: a.ID.String(), Generation: issuer.spec.Path.Generation.String(),
		PredecessorSHA256: fp(left.cert.Raw), Profile: classic, Operation: decision.Renew,
		Start: at, End: at.Add(30 * day), MaxSeconds: 30 * 86400,
	}
	configure([]decision.Exemption{grant}, rule, component, second)
	transport.holder(t, right, key).deniedRenewal(t, "ALGORITHM_RESTRICTED")
	renewed := holder.successor(t, "renew", nil, nil, 201)
	renewed.receipt(t, f.store, issuer)
	require.NoError(t, renewed.cert.CheckSignatureFrom(issuer.cert))
	require.Equal(t, left.cert.RawSubjectPublicKeyInfo, renewed.cert.RawSubjectPublicKeyInfo)
	require.Equal(t, 60*day, left.cert.NotAfter.Sub(left.cert.NotBefore))
	require.Equal(t, 30*day, renewed.cert.NotAfter.Sub(renewed.cert.NotBefore))
	member, err := f.store.Membership(sha256.Sum256(renewed.cert.Raw))
	require.NoError(t, err)
	require.NotNil(t, member.Decisions)
	require.Equal(t, []decision.RuleReference{{ID: grant.ID, Version: grant.Version}}, member.Decisions.Current.Exceptions)
	transport.holder(t, renewed, key).deniedRenewal(t, "ALGORITHM_RESTRICTED")
	expectedGroups[fp(renewed.cert.Raw)] = a.ID.String()
	expected[fp(renewed.cert.Raw)] = []string{rule.ID, second.ID}
	scan(grant.End, expected)
	rule.Version++
	rule.State = decision.Prohibit
	rule.AllowException = false
	configure(nil, rule, component, second)
	holder.deniedRenewal(t, "ALGORITHM_PROHIBITED")
	scan(grant.End, expected)
	t.Logf("renewal=%s previous=60d granted=30d end=%s notAfter=%s next=ALGORITHM_PROHIBITED",
		fp(renewed.cert.Raw), grant.End.Format(time.RFC3339), renewed.cert.NotAfter.Format(time.RFC3339))
}
