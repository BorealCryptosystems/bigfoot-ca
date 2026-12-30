// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/stretchr/testify/require"
)

func TestBoundACMEHistoricalRevocation(t *testing.T) {
	testHistoricalACMERevocation(t, false)
}

func TestBoundACMECompositeHistoricalRevocation(t *testing.T) {
	testHistoricalACMERevocation(t, true)
}

func testHistoricalACMERevocation(t *testing.T, compositeSubject bool) {
	t.Helper()
	var profiles []decision.Algorithm
	if compositeSubject {
		name, err := composite.MLDSA44Ed25519.Name()
		require.NoError(t, err)
		profiles = append(profiles, decision.Algorithm{Name: name})
	}
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow, profiles...)
	if compositeSubject {
		key, err := composite.Generate(composite.MLDSA44Ed25519)
		require.NoError(t, err)
		limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
		der, err := composite.CreateCertificateRequest(&x509.CertificateRequest{DNSNames: []string{"order.example.test"}}, key, limits)
		require.NoError(t, err)
		request, err := casapi.ParseSignatureRequest(der, limits)
		require.NoError(t, err)
		f.csr, err = request.SignatureProjection()
		require.NoError(t, err)
	}
	ctx := t.Context()
	ready, err := f.public.client.GetOrderContext(ctx, f.public.location)
	require.NoError(t, err)
	require.NoError(t, f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, f.csr))
	completed, err := f.public.client.GetOrderContext(ctx, f.public.location)
	require.NoError(t, err)
	leaf, chain, err := f.public.client.GetCertificateContext(ctx, completed.CertificateURL)
	require.NoError(t, err)
	require.NoError(t, leaf.CheckSignatureFrom(chain[0]))
	receipt, err := f.issuer.store.ByLeaf(leaf.Raw)
	require.NoError(t, err)
	// A bare options flag is not an authorization capability.
	require.Error(t, f.instance.auth.Revoke(ctx, &authority.RevokeOptions{
		ACME: true, PassiveOnly: true, Crt: leaf, Serial: leaf.SerialNumber.String(),
	}))
	_, err = f.issuer.store.Revocation(receipt.ID)
	require.ErrorIs(t, err, registry.ErrMissing)
	foreign := newBoundOrder(t, f.instance)
	reason := 5
	require.Error(t, foreign.client.RevokeCertificateWithAccountKeyContext(ctx, leaf, &reason))
	_, err = f.issuer.store.Revocation(receipt.ID)
	require.ErrorIs(t, err, registry.ErrMissing)

	old, err := f.issuer.store.LoadProposal(f.order.Assignment.Revision.Candidate)
	require.NoError(t, err)
	next, source, _ := registerNextIssuer(t, f.issuer.store, f.issuer.url+"-next")
	spec := old.Spec
	spec.Issuers[0].State = decision.RevocationOnly
	spec.Issuers = append(spec.Issuers, next)
	for i := range spec.Bindings {
		spec.Bindings[i].Fixed = next.Path.Generation
	}
	rules := listenerRules(spec.Issuers)
	profile, err := f.issuer.store.IssuedProfile(receipt.ID)
	require.NoError(t, err)
	rules.Revocation = []authority.RevocationGrant{{Token: true, Policy: decision.Policy{
		Scope: decision.Scope{Generation: receipt.Request.Path.Generation, Signer: spec.Issuers[0].Profile,
			Protocol: decision.ACME, Provisioner: boundProvisioner, Population: "all", Subject: profile},
		Global: decision.Rights{Revoke: decision.Allow},
	}}}
	f.issuer.changeListener(t, spec, rules, []issuers.Source{f.issuer.source, source}, next.CRLScope)
	require.NoError(t, f.public.client.RevokeCertificateWithAccountKeyContext(ctx, leaf, &reason))
	revoked, err := f.issuer.store.Revocation(receipt.ID)
	require.NoError(t, err)
	require.Equal(t, receipt.Request.Publication, revoked.Scope)
	require.Equal(t, reason, revoked.Request.Reason)
	// The repeat is diagnosed from this exact historical leaf, not the
	// legacy serial table, and must not create a second recording.
	err = f.public.client.RevokeCertificateWithAccountKeyContext(ctx, leaf, &reason)
	require.ErrorContains(t, err, "already revoked")
	repeated, err := f.issuer.store.Revocation(receipt.ID)
	require.NoError(t, err)
	require.Equal(t, revoked, repeated)
	require.NoError(t, f.instance.auth.ScopedLists().Publish(ctx, revoked.Scope))
	status, err := f.issuer.store.CRLStatus(revoked.Scope)
	require.NoError(t, err)
	require.Equal(t, revoked.Sequence, status.Published.Covered)
	require.NoError(t, f.issuer.store.CheckPublicationEvidence(revoked.Scope))
	der, err := f.instance.auth.ScopedLists().Distribution(f.issuer.url)
	require.NoError(t, err)
	list, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(chain[0]))
	require.Len(t, list.RevokedCertificateEntries, 1)
	require.Zero(t, leaf.SerialNumber.Cmp(list.RevokedCertificateEntries[0].SerialNumber))
	untouched, err := f.issuer.store.CRLStatus(next.CRLScope)
	require.NoError(t, err)
	require.Zero(t, untouched.Decisions)
}

func TestBoundKEMRevocationCoverage(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	ctx := t.Context()
	current, err := f.issuer.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.issuer.store.LoadProposal(current.Candidate)
	require.NoError(t, err)
	rules := listenerRules(proposal.Spec.Issuers)
	// A key-encipherment leaf cannot use the certificate-key JWS route.
	// Removing the account grant must fail before any issuance.
	mask, ok := decision.ExtendedUsages(nil)
	require.True(t, ok)
	scope := decision.Scope{Generation: proposal.Spec.Issuers[0].Path.Generation,
		Signer: proposal.Spec.Issuers[0].Profile, Protocol: decision.ACME, Provisioner: boundProvisioner,
		Population: "all", Subject: decision.Profile{Algorithm: decision.Algorithm{Name: string(mlkem.MLKEM768)},
			Usage: x509.KeyUsageKeyEncipherment, Extended: mask}}
	rules.Certificates = []decision.Policy{{Scope: scope, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted}}
	rules.Revocation = []authority.RevocationGrant{{Self: true, Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}}}
	bad, permit := f.issuer.prepareListener(t, proposal.Spec, rules, []issuers.Source{f.issuer.source})
	permit.Action = authority.InspectRevision
	var loss *registry.RevocationCoverageError
	require.ErrorAs(t, f.issuer.service.Runtime().Validate(ctx, permit, bad), &loss)
	ready, err := f.client.GetOrderContext(ctx, f.location)
	require.NoError(t, err)
	require.NoError(t, f.client.FinalizePoPOrderContext(ctx, ready.FinalizeURL))
	stored, err := f.db.GetOrder(ctx, f.order.ID)
	require.NoError(t, err)
	certificate, err := f.db.GetCertificate(ctx, stored.CertificateID)
	require.NoError(t, err)
	require.NoError(t, composite.CheckKEMIssuer(certificate.Leaf, certificate.Intermediates[0]))
	reason := 1
	require.NoError(t, f.client.RevokeCertificateWithAccountKeyContext(ctx, certificate.Leaf, &reason))
	receipt, err := f.issuer.store.ByLeaf(certificate.Leaf.Raw)
	require.NoError(t, err)
	revoked, err := f.issuer.store.Revocation(receipt.ID)
	require.NoError(t, err)
	require.NoError(t, f.instance.auth.ScopedLists().Publish(ctx, revoked.Scope))
	der, err := f.instance.auth.ScopedLists().Distribution(f.issuer.url)
	require.NoError(t, err)
	list, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(certificate.Intermediates[0]))
	require.Len(t, list.RevokedCertificateEntries, 1)
	require.Zero(t, certificate.Leaf.SerialNumber.Cmp(list.RevokedCertificateEntries[0].SerialNumber))
}
