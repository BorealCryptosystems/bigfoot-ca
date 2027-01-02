// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"path"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// The signed order carries its authenticated account. The client never
// supplies an internal group selector. A pending order cannot be redirected.
func TestRoutedPopulationACME(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	ctx := t.Context()
	store := f.issuer.store
	client := f.public.client
	id := registry.DefaultGroupID(store.AuthorityID())
	configure := func(version uint64, allow bool) {
		t.Helper()
		head, catalog, err := store.CertificateGroups()
		require.NoError(t, err)
		require.Len(t, catalog.Groups, 1)
		policy := &decision.PopulationPolicy{Group: id.String(), Version: version}
		for _, op := range []decision.Operation{decision.Issue, decision.Renew, decision.Rekey} {
			w := decision.Window{ID: string(op), Operation: op, Allow: allow}
			if allow {
				w.Generation = f.binding.Assignment.Path.Generation.String()
				w.Profiles = []decision.Algorithm{{Name: "ECDSA", Curve: "P-256"}}
				w.MaxSeconds = 3600
				if op != decision.Issue {
					w.MaxSeconds = 1800
				}
			}
			policy.Windows = append(policy.Windows, w)
		}
		catalog.Groups[0].Policy = policy
		applyGroupChange(t, store, f.issuer.guard, registry.PopulationDraft{Base: head, Catalog: catalog, Action: "configure"})
	}
	ready, err := client.GetOrderContext(ctx, f.public.location)
	require.NoError(t, err)
	configure(1, false)
	require.Error(t, client.FinalizeOrderContext(ctx, ready.FinalizeURL, f.csr))
	protocolReceiptCount(t, &f, f.order.AccountID, 0)

	configure(2, true)
	protocolRights(t, &f, decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow}, false)
	complete := func(replaces string, changeKey bool, operation registry.Operation) string {
		t.Helper()
		order, location := protocolReadyOrder(t, &f, client, f.csr.DNSNames, replaces)
		private, err := f.db.GetOrder(ctx, path.Base(location))
		require.NoError(t, err)
		require.NotNil(t, private.Assignment)
		require.Equal(t, id, private.Assignment.Group)
		require.Equal(t, f.order.AccountID, private.AccountID)
		csr := f.csr
		if changeKey {
			csr = protocolCSR(t, f.csr.DNSNames...)
		}
		require.NoError(t, client.FinalizeOrderContext(ctx, order.FinalizeURL, csr))
		done, err := client.GetOrderContext(ctx, location)
		require.NoError(t, err)
		require.Equal(t, acme.StatusValid, done.Status)
		leaf, chain, err := client.GetCertificateContext(ctx, done.CertificateURL)
		require.NoError(t, err)
		require.NotEmpty(t, chain)
		require.NoError(t, leaf.CheckSignatureFrom(chain[0]))
		require.Equal(t, csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo)
		member, err := store.Membership(sha256.Sum256(leaf.Raw))
		require.NoError(t, err)
		require.Equal(t, id, member.Current)
		record, err := store.Issuance(member.Issuance)
		require.NoError(t, err)
		require.Equal(t, *private.Assignment, record.Request.Assignment)
		require.Equal(t, operation, record.Request.Operation)
		duration := time.Hour
		if operation != registry.Issue {
			duration = 30 * time.Minute
		}
		require.Equal(t, duration, leaf.NotAfter.Sub(leaf.NotBefore))
		ari, err := acme.ARIIdentifier(leaf)
		require.NoError(t, err)
		return ari
	}
	prior := complete("", false, registry.Issue)
	replacement := complete(prior, false, registry.Renew)
	complete(replacement, true, registry.Rekey)
	protocolReceiptCount(t, &f, f.order.AccountID, 3)
	pending, _ := protocolReadyOrder(t, &f, client, f.csr.DNSNames, "")
	configure(3, false)
	require.Error(t, client.FinalizeOrderContext(ctx, pending.FinalizeURL, f.csr))
	protocolReceiptCount(t, &f, f.order.AccountID, 3)
}
