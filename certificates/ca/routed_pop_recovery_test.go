// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/stretchr/testify/require"
)

// Cut callbacks interrupt real components at their durable boundaries. They
// do not replace the registry, journal, signer, authority store or HTTP server.
func (f *boundPoPFixture) cut(t *testing.T, at string) ([][]byte, casapi.KEMIssuanceDecision) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p, err := f.instance.auth.LoadProvisionerByID(f.order.ProvisionerID)
	require.NoError(t, err)
	prov := p.(*provisioner.ACME)
	options, err := prov.AuthorizeSign(ctx, "")
	require.NoError(t, err)
	data := x509util.CreateTemplateData("order.example.test", []string{"order.example.test"})
	template, err := provisioner.CustomTemplateOptions(prov.GetOptions(), data, x509util.DefaultKEMLeafTemplate)
	require.NoError(t, err)
	options = append(options, template)
	binding := authority.ACMEOrderBinding{Assignment: *f.order.Assignment, OrderID: f.order.ID,
		AccountID: f.order.AccountID, ProvisionerID: f.order.ProvisionerID, InitialPolicyDigest: sha256.Sum256(f.order.InitialPolicyJSON)}
	prepared, err := f.instance.auth.PrepareACMEIssuer(ctx, binding, f.order.InitialPolicyJSON)
	require.NoError(t, err)
	key, err := mlkem.ParseSPKI(f.spki)
	require.NoError(t, err)
	leaf := &x509.Certificate{PublicKey: key, RawSubjectPublicKeyInfo: f.spki,
		DNSNames: []string{"order.example.test"}, KeyUsage: x509.KeyUsageKeyEncipherment}
	opts := provisioner.SignOptions{NotBefore: provisioner.NewTimeDuration(f.order.NotBefore), NotAfter: provisioner.NewTimeDuration(f.order.NotAfter)}
	token, err := f.db.BeginPoPFinalizer(ctx, f.order.ID)
	require.NoError(t, err)
	defer f.db.EndPoPFinalizer(f.order.ID, token)
	var raw [][]byte
	var pinned casapi.KEMIssuanceDecision
	interruption := errors.New("test interruption at real PoP boundary")
	cb := authority.ACMEKEMSignCallbacks{Serial: big.NewInt(1122334455).String(),
		BeforeSign: func(ctx context.Context) error {
			var ok bool
			pinned, ok = casapi.KEMIssuanceDecisionFromContext(ctx)
			require.True(t, ok)
			_, err := f.db.ReservePoPOrder(ctx, f.order.AccountID, f.order.ProvisionerID, f.order.ID, token)
			if err != nil {
				return err
			}
			if f.afterReserve != nil {
				f.afterReserve()
			}
			if err := f.db.ClaimPoPSigning(ctx, f.order.AccountID, f.order.ProvisionerID, f.order.ID, token); err != nil {
				return err
			}
			if f.afterClaim != nil {
				f.afterClaim()
			}
			if at == "after-claim" {
				return interruption
			}
			if at == "cancel-after-claim" {
				cancel()
			}
			return nil
		},
		AfterSign: func(ctx context.Context, chain []*x509.Certificate) error {
			for _, cert := range chain {
				raw = append(raw, append([]byte(nil), cert.Raw...))
			}
			if f.afterResult != nil {
				f.afterResult()
			}
			if at == "before-journal" {
				return interruption
			}
			if at == "after-journal-no-proof" {
				require.NotNil(t, authority.ACMEKEMResultFromContext(ctx))
				require.Nil(t, authority.ACMEKEMResultFromContext(t.Context()))
				require.Error(t, f.db.StageSignedPoPOrder(t.Context(), f.order.AccountID, f.order.ProvisionerID, f.order.ID, token, chain))
			}
			if err := f.db.StageSignedPoPOrder(ctx, f.order.AccountID, f.order.ProvisionerID, f.order.ID, token, chain); err != nil {
				return err
			}
			if at == "after-journal" || at == "after-journal-no-proof" {
				return interruption
			}
			return nil
		}}
	check := func(store *registry.Store, _ *x509.Certificate, grant registry.Authorization) (registry.Authorization, error) {
		return f.order.ClassifyFinalization(ctx, f.db, prov, store, grant, nil)
	}
	_, err = prepared.SignKEM(ctx, f.spki, leaf, opts, cb, check, options...)
	if at == "after-ca-store" {
		require.NoError(t, err)
	} else if at == "cancel-after-claim" {
		require.ErrorIs(t, err, context.Canceled)
	} else {
		require.ErrorIs(t, err, interruption)
	}
	return raw, pinned
}

func (f *boundPoPFixture) restart(t *testing.T, configure ...func()) {
	t.Helper()
	cfg := f.instance.config
	require.NoError(t, f.instance.Stop())
	for _, change := range configure {
		change()
	}
	f.client.client.CloseIdleConnections()
	require.NoError(t, f.issuer.service.Runtime().Close())
	require.NoError(t, f.issuer.store.Close())
	f.issuer.openTransition(t, cfg, nil)
	head, err := f.issuer.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.issuer.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	raw, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
	require.NoError(t, err)
	var policies authority.IssuerPolicies
	require.NoError(t, json.Unmarshal(raw, &policies))
	candidate := authority.IssuerCandidate{
		Activation: registry.Activation{Candidate: head.Candidate, Expected: head, Epoch: f.issuer.store.Epoch(),
			Authority: f.issuer.store.AuthorityID(), Policy: proposal.Policy, Approval: proposal.Approval, OtherRoles: []identity.PublicKey{}},
		Keys: listenerCatalog(t, f.issuer.store, proposal.Spec.Issuers, []issuers.Source{f.issuer.source}), Policies: policies}
	_, err = f.issuer.service.Runtime().Reopen(t.Context(), authority.RevisionPermit{
		Action: authority.ReopenRevision, Approval: proposal.Approval, Candidate: head.Candidate, Expected: head, Epoch: f.issuer.store.Epoch()}, candidate)
	require.NoError(t, err)
	instance, err := New(cfg, WithQuiet(true), WithIssuerService(f.issuer.service))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	serveBudgetListener(t, instance, instance.acmeSrv, reuseListener(t, cfg.ACMEAddress))
	f.instance = instance
	f.db = instance.acmeDB.(*acmedb.DB)
}

func TestRoutedPoPRecovery(t *testing.T) {
	for _, cut := range []string{"after-claim", "before-journal", "after-journal", "after-journal-no-proof", "after-ca-store"} {
		t.Run(cut, func(t *testing.T) {
			f := newBoundPoPFixture(t, mlkem.MLKEM768)
			raw, pinned := f.cut(t, cut)
			require.True(t, pinned.Valid())
			f.restart(t)
			observed, err := f.client.GetOrderContext(t.Context(), f.location)
			require.NoError(t, err)
			if cut == "after-claim" {
				require.Equal(t, acme.StatusProcessing, observed.Status)
				require.Empty(t, observed.CertificateURL)
				require.Error(t, f.client.FinalizePoPOrderContext(t.Context(), observed.FinalizeURL))
				_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
				return
			}
			require.Equal(t, acme.StatusValid, observed.Status)
			final, err := f.db.GetOrder(t.Context(), f.order.ID)
			require.NoError(t, err)
			cert, err := f.db.GetCertificate(t.Context(), final.CertificateID)
			require.NoError(t, err)
			require.Equal(t, raw[0], cert.Leaf.Raw)
			require.Equal(t, pinned.Serial, cert.Leaf.SerialNumber.String())
			require.NoError(t, f.client.FinalizePoPOrderContext(t.Context(), observed.FinalizeURL))
			again, err := f.db.GetOrder(t.Context(), f.order.ID)
			require.NoError(t, err)
			require.Equal(t, final.CertificateID, again.CertificateID)
		})
	}
}
