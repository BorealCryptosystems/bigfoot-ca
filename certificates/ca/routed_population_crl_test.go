// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// A restriction can prohibit a new CRL signature. Neither the underlying
// revocation nor the already published proof disappears in that state.
func TestRoutedPopulationCRL(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer := transitionSigner(t, cfg)
	issuer := makeTransitionIssuer(t, "crl", cfg.InsecureAddress, false)
	f := transitionSite(t, issuer)
	guard := f.openTransition(t, cfg, nil)
	issuer.register(t, f.store)
	ref := issuer.spec.CRLScope
	f.transition(t, []transitionIssuer{issuer}, ref)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	protected := migrationGroup("protected", issuer, issuer, issuer.spec.Profile, issuer.spec.Profile)
	configure := func(rule decision.Restriction, exceptions ...decision.Exemption) {
		t.Helper()
		head, catalog, err := f.store.CertificateGroups()
		require.NoError(t, err)
		if len(catalog.Groups) == 1 {
			catalog.Groups = append(catalog.Groups, protected)
		}
		catalog.Restrictions = []decision.Restriction{rule}
		catalog.Exceptions = exceptions
		applyGroupChange(t, f.store, guard, registry.PopulationDraft{Action: "configure", Base: head, Catalog: catalog})
	}
	now := time.Now().UTC().Truncate(time.Second)
	rule := decision.Restriction{
		ID: "list", Version: 1, Author: "operator", Reason: "publisher replacement",
		State: decision.Prohibit, Group: protected.ID.String(), Generation: issuer.spec.Path.Generation.String(),
		Roles: []decision.CryptoRole{decision.CRLSignature}, Operations: []decision.Operation{decision.PublishCRL},
		Profile: issuer.spec.Profile, Hash: "SHA-256",
	}
	configure(rule)
	ctx := t.Context()
	lists := instance.auth.ScopedLists()
	other := client.issue(t, "other.example", false, uuid.Nil, 201)
	// An empty group has no claim on this shared list yet.
	require.NoError(t, lists.Publish(ctx, ref))
	old := client.readList(t, issuer)
	leaf := client.issueInGroup(t, "member.example", transitionKey(t, false), uuid.Nil, protected.Name, 201)
	leaf.membership(t, f.store, protected.ID, protected.ID, protected.ID)
	client.revoke(t, leaf)
	record, err := f.store.Revocation(leaf.id)
	require.NoError(t, err)
	require.Equal(t, ref, record.Scope)
	_, err = f.store.Revocation(other.id)
	require.ErrorIs(t, err, registry.ErrMissing)
	checkDenied := func(code string) {
		t.Helper()
		before, err := f.store.CRLStatus(ref)
		require.NoError(t, err)
		var blocked *registry.PopulationError
		require.ErrorAs(t, lists.Publish(ctx, ref), &blocked)
		require.Equal(t, code, blocked.Code)
		after, err := f.store.CRLStatus(ref)
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Equal(t, old, client.readList(t, issuer))
	}
	checkInventory := func(published []byte, affected int) {
		t.Helper()
		head, _, err := f.store.CertificateGroups()
		require.NoError(t, err)
		report := decision.NewExposureReport(time.Now().UTC())
		fp := sha256.Sum256(published)
		require.NoError(t, f.store.WalkInventory(ctx, head, func(_ registry.CertificateMembership, row decision.InventoryRow) error {
			require.Equal(t, hex.EncodeToString(fp[:]), row.CRLIdentifier)
			require.Contains(t, row.Uses, decision.CryptoUse{
				Role: decision.CRLSignature, Algorithm: issuer.spec.Profile, Hash: "SHA-256", Generation: issuer.spec.Path.Generation.String(),
			})
			return report.Add(row)
		}))
		summary := report.Result(true)
		require.True(t, summary.Complete)
		require.Equal(t, 2, summary.Total)
		require.Equal(t, 1, summary.DistinctCRLs)
		require.Equal(t, affected, summary.Exposed)
		require.Equal(t, affected, summary.ByCause[rule.ID])
		require.Equal(t, 1, summary.ByStatus["revoked"])
		require.Equal(t, affected-1, summary.ValidExposed)
	}
	checkDenied("ALGORITHM_PROHIBITED")
	checkInventory(old, 1)
	// A targeted exception for one group cannot override a restriction
	// applying to all groups sharing this publication scope.
	rule.Version++
	rule.Group = ""
	rule.State = decision.Restrict
	rule.AllowException = true
	e := decision.Exemption{
		ID: "list-exception", Version: 1, RestrictionID: rule.ID, TargetVersion: rule.Version,
		Author: "operator", Approver: "approver", Reason: "short transition",
		Operation: decision.PublishCRL, Generation: rule.Generation, Group: protected.ID.String(),
		Start: now.Add(-time.Minute), End: now.Add(time.Hour),
	}
	configure(rule, e)
	checkDenied("ALGORITHM_RESTRICTED")
	e.Version++
	e.Group = ""
	configure(rule, e)
	require.NoError(t, lists.Publish(ctx, ref))
	der := client.readList(t, issuer)
	crl, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	require.NoError(t, crl.CheckSignatureFrom(issuer.cert))
	require.Equal(t, x509.ECDSAWithSHA256, crl.SignatureAlgorithm)
	require.Len(t, crl.RevokedCertificateEntries, 1)
	require.Zero(t, crl.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.cert.SerialNumber))
	require.NotEqual(t, old, der)
	checkInventory(der, 2)
}
