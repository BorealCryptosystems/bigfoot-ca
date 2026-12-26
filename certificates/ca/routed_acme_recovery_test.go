// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
)

// reopen closes every owned component and reopens the persisted revision,
// using the same HTTPS origin. It neither activates a revision nor reissues.
func (f *preparedACMEFixture) reopen(t *testing.T, configure ...func()) {
	t.Helper()
	cfg := f.instance.config
	require.NoError(t, f.instance.Stop())
	for _, change := range configure {
		change()
	}
	f.public.client.client.CloseIdleConnections()
	require.NoError(t, f.issuer.service.Runtime().Close())
	require.NoError(t, f.issuer.store.Close())
	f.issuer.openTransition(t, cfg, nil)
	head, err := f.issuer.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.issuer.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	rawPolicy, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
	require.NoError(t, err)
	var policies authority.IssuerPolicies
	require.NoError(t, json.Unmarshal(rawPolicy, &policies))
	candidate := authority.IssuerCandidate{
		Activation: registry.Activation{
			Candidate:  head.Candidate,
			Expected:   head,
			Epoch:      f.issuer.store.Epoch(),
			Authority:  f.issuer.store.AuthorityID(),
			Policy:     proposal.Policy,
			Approval:   proposal.Approval,
			OtherRoles: []identity.PublicKey{},
		},
		Keys:     listenerCatalog(t, f.issuer.store, proposal.Spec.Issuers, []issuers.Source{f.issuer.source}),
		Policies: policies,
	}
	_, err = f.issuer.service.Runtime().Reopen(t.Context(), authority.RevisionPermit{
		Action:    authority.ReopenRevision,
		Approval:  proposal.Approval,
		Candidate: head.Candidate,
		Expected:  head,
		Epoch:     f.issuer.store.Epoch(),
	}, candidate)
	require.NoError(t, err)
	restarted, err := New(cfg, WithQuiet(true), WithIssuerService(f.issuer.service))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, restarted.Stop()) })
	serveBudgetListener(t, restarted, restarted.acmeSrv, reuseListener(t, cfg.ACMEAddress))
	f.instance = restarted
	f.db = restarted.acmeDB.(*acmedb.DB)
}

func TestBoundACMERecoverPublishedResult(t *testing.T) {
	for _, cut := range []string{"before-journal", "after-journal", "after-ca-store"} {
		t.Run(cut, func(t *testing.T) {
			f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
			ctx := t.Context()
			ready, err := f.public.client.GetOrderContext(ctx, f.public.location)
			require.NoError(t, err)
			f.interruptResult = errors.New("test interruption after real signing")
			var exact acme.ClassicLocalSignedResult
			f.checkResult = func(input acme.ClassicLocalSignedResult) {
				exact = input
				if cut == "before-journal" {
					return
				}
				require.NoError(t, f.db.RecordClassicLocalSignedResult(ctx, input))
				if cut == "after-journal" {
					return
				}
				require.NoError(t, f.instance.auth.StoreClassicSQLCertificate(ctx, certdb.ClassicSQLCACertificate{
					OrderID:             input.OrderID,
					AccountID:           input.AccountID,
					ProvisionerID:       input.ProvisionerID,
					CSRHash:             input.CSRHash,
					IssuerFingerprint:   input.IssuerFingerprint,
					Serial:              input.Serial,
					IntentDigest:        input.IntentDigest,
					ChainDER:            input.ChainDER,
					CertificateDataJSON: input.CertificateDataJSON,
				}))
			}
			f.sign(t, true)
			require.NotEmpty(t, exact.ChainDER)
			intent, digest, err := f.db.GetClassicLocalFinalizationIntent(ctx, f.order.ID)
			require.NoError(t, err)
			require.Equal(t, exact.IntentDigest, digest)
			require.Equal(t, exact.CertificateDataJSON, intent.CertificateDataJSON)
			require.Error(t, f.db.BeginClassicLocalSigning(ctx, intent, digest))

			f.reopen(t)
			retained, err := f.db.GetOrder(ctx, f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusProcessing, retained.Status)

			// A different CSR cannot use observation as a success response.
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				DNSNames: f.csr.DNSNames,
			}, key)
			require.NoError(t, err)
			other, err := x509.ParseCertificateRequest(der)
			require.NoError(t, err)
			err = f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, other)
			var problem *acme.Error
			require.ErrorAs(t, err, &problem)
			require.Equal(t, "urn:ietf:params:acme:error:badCSR", problem.Type)
			retained, err = f.db.GetOrder(ctx, f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusProcessing, retained.Status)

			if cut == "after-ca-store" {
				require.NoError(t, f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, f.csr))
			}
			completed, err := f.public.client.GetOrderContext(ctx, f.public.location)
			require.NoError(t, err)
			require.Equal(t, acme.StatusValid, completed.Status)
			leaf, chain, err := f.public.client.GetCertificateContext(ctx, completed.CertificateURL)
			require.NoError(t, err)
			require.Equal(t, exact.ChainDER[0], leaf.Raw)
			require.Equal(t, exact.ChainDER[1], chain[0].Raw)
			require.NoError(t, leaf.CheckSignatureFrom(chain[0]))
			require.NoError(t, f.public.client.FinalizeOrderContext(ctx, completed.FinalizeURL, f.csr))
			stored, err := f.db.GetClassicLocalSignedResult(ctx, f.order.ID)
			require.NoError(t, err)
			require.Equal(t, exact.ChainDER, stored.ChainDER)
			require.Equal(t, exact.CertificateDataJSON, stored.CertificateDataJSON)
			require.True(t, stored.CompletedBeforeExpiry)
			ids, _, err := f.issuer.store.Entries(registry.ByAccount(sha256.Sum256([]byte(f.order.AccountID))), 0, 10)
			require.NoError(t, err)
			require.Len(t, ids, 1)
		})
	}
}

func TestBoundACMEUnknownKeepsProcessing(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	ctx := t.Context()
	ready, err := f.public.client.GetOrderContext(ctx, f.public.location)
	require.NoError(t, err)
	prepared, err := f.instance.auth.PrepareACMEIssuer(ctx, f.binding, f.order.InitialPolicyJSON)
	require.NoError(t, err)
	serial, err := acmedb.NewClassicLocalSerial()
	require.NoError(t, err)
	intent := acme.ClassicLocalFinalizationIntent{
		Assignment:          f.order.Assignment,
		OrderID:             f.order.ID,
		AccountID:           f.order.AccountID,
		ProvisionerID:       f.order.ProvisionerID,
		CSR:                 acme.RoutedSignatureCSR{DER: f.csr.Raw},
		IssuerFingerprint:   prepared.IssuerFingerprint(),
		Serial:              serial,
		CertificateDataJSON: prepared.CertificateData(),
	}
	_, digest, err := f.db.ReserveClassicLocalFinalization(ctx, intent)
	require.NoError(t, err)
	require.NoError(t, f.db.BeginClassicLocalSigning(ctx, intent, digest))
	f.reopen(t)
	for range 2 {
		observed, err := f.public.client.GetOrderContext(ctx, f.public.location)
		require.NoError(t, err)
		require.Equal(t, acme.StatusProcessing, observed.Status)
		require.Empty(t, observed.CertificateURL)
		stored, readErr := f.db.GetOrder(ctx, f.order.ID)
		require.NoError(t, readErr)
		logged, logErr := stored.ToLog()
		require.NoError(t, logErr)
		require.Contains(t, logged, `"issuerFinalization":"awaiting-verified-result"`)
		err = f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, f.csr)
		var problem *acme.Error
		require.ErrorAs(t, err, &problem)
		require.Equal(t, "urn:ietf:params:acme:error:orderNotReady", problem.Type)
	}
	_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.ErrorIs(t, err, registry.ErrMissing)
	_, err = f.db.GetClassicLocalSignedResult(ctx, f.order.ID)
	require.Error(t, err)
}
