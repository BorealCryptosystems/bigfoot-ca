// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"path"
	"testing"
	"time"

	"github.com/google/uuid"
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

func TestRoutedPopulationACMEMoved(t *testing.T) {
	for _, tc := range []struct {
		name        string
		operation   registry.Operation
		moveBack    bool
		stale       bool
		denyRenew   bool
		noAdmission bool
	}{
		{name: "renew", operation: registry.Renew},
		{name: "rekey", operation: registry.Rekey},
		{name: "back-to-default", operation: registry.Renew, moveBack: true},
		{name: "move-after-order", operation: registry.Renew, stale: true},
		{name: "deny-renew", operation: registry.Renew, denyRenew: true},
		{name: "new-generation", operation: registry.Issue},
		{name: "deny-new-admission", operation: registry.Issue, noAdmission: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Allow the ECDSA subject explicitly under both the original
			// issuer and the optional ML-DSA issuer.
			f := newPreparedACMEFixture(t, decision.Allow, decision.Allow,
				decision.Algorithm{Name: "ECDSA", Curve: "P-256"})
			ctx := t.Context()
			store := f.issuer.store
			client := f.public.client
			old, replaces := protocolPredecessor(t, &f)
			selected := protocolRights(t, &f, decision.Rights{
				Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow,
			}, tc.operation == registry.Issue)
			h, c, err := store.CertificateGroups()
			require.NoError(t, err)
			group := registry.CertificateGroup{
				ID: uuid.New(), Name: "moved", State: registry.GroupActive,
				Access: []registry.GroupAccess{{
					Protocol: registry.ACME, Provisioner: f.order.ProvisionerID, Binding: f.binding.Assignment.EffectivePopulation(),
				}},
			}
			if tc.noAdmission {
				group.Access = nil
			}
			if tc.denyRenew {
				group.Policy = &decision.PopulationPolicy{
					Group: group.ID.String(), Version: 1,
					Windows: []decision.Window{
						{ID: "issue", Operation: decision.Issue, Allow: false},
						{ID: "renew", Operation: decision.Renew, Allow: false},
						{ID: "rekey", Operation: decision.Rekey, Allow: false},
					},
				}
			}
			c.Groups = append(c.Groups, group)
			applyGroupChange(t, store, f.issuer.guard, registry.PopulationDraft{Base: h, Catalog: c, Action: "configure"})
			move := func(target uuid.UUID) {
				t.Helper()
				head, catalog, err := store.CertificateGroups()
				require.NoError(t, err)
				applyGroupChange(t, store, f.issuer.guard, registry.PopulationDraft{
					Base: head, Catalog: catalog, Action: "move", Target: target,
					Fingerprints: []registry.Digest{sha256.Sum256(old.Raw)},
				})
			}
			def := registry.DefaultGroupID(store.AuthorityID())
			want := group.ID
			move(want)
			if tc.moveBack {
				want = def
				move(want)
			}
			prior, err := store.Membership(sha256.Sum256(old.Raw))
			require.NoError(t, err)
			require.Equal(t, want, prior.Current)
			order, location := protocolReadyOrder(t, &f, client, f.csr.DNSNames, replaces)
			private, err := f.db.GetOrder(ctx, path.Base(location))
			require.NoError(t, err)
			require.NotNil(t, private.Assignment)
			require.Equal(t, want, private.Assignment.Group)
			require.Equal(t, selected, private.Assignment.Path)
			head, _, err := store.CertificateGroups()
			require.NoError(t, err)
			require.Equal(t, head.Digest, private.Assignment.GroupRevision)
			if tc.operation == registry.Renew && !tc.moveBack && !tc.stale && !tc.denyRenew {
				require.NoError(t, f.db.CheckOrderMandate(ctx, private))
				for _, change := range []func(*acme.Order){
					func(o *acme.Order) { o.AccountID = "foreign" },
					func(o *acme.Order) { o.ProvisionerID = "foreign" },
					func(o *acme.Order) { o.Replaces = "" },
					func(o *acme.Order) { o.Assignment.Group = def },
					func(o *acme.Order) { o.Assignment.GroupRevision = registry.Digest{} },
				} {
					wrong, err := f.db.GetOrder(ctx, private.ID)
					require.NoError(t, err)
					change(wrong)
					require.Error(t, f.db.CheckOrderMandate(ctx, wrong))
				}
			}
			if tc.stale {
				move(def)
			}
			if tc.stale || tc.denyRenew || tc.noAdmission {
				err := client.FinalizeOrderContext(ctx, order.FinalizeURL, f.csr)
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
				stored, err := f.db.GetOrder(ctx, private.ID)
				require.NoError(t, err)
				require.Empty(t, stored.CertificateID)
				require.Equal(t, acme.StatusReady, stored.Status)
				require.Equal(t, private.Assignment, stored.Assignment)
				_, err = store.ByIntent(registry.ACME, sha256.Sum256([]byte(stored.ID)), sha256.Sum256([]byte(stored.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
				protocolReceiptCount(t, &f, f.order.AccountID, 1)
				return
			}
			csr := f.csr
			if tc.operation == registry.Rekey {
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
			require.Equal(t, want, member.Current)
			if tc.operation != registry.Issue {
				require.Equal(t, prior.Origin, member.Origin)
			}
			record, err := store.Issuance(member.Issuance)
			require.NoError(t, err)
			require.Equal(t, *private.Assignment, record.Request.Assignment)
			require.Equal(t, tc.operation, record.Request.Operation)
			require.Equal(t, prior.Issuance, record.Request.Previous)
			protocolReceiptCount(t, &f, f.order.AccountID, 2)
		})
	}
}

func TestRoutedPopulationACMEReplacementOwner(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	old, _ := protocolPredecessor(t, &f)
	for _, tc := range []struct {
		name, provisioner, account string
		leaf                       []byte
	}{
		{"foreign-account", f.order.ProvisionerID, "another-account", old.Raw},
		{"foreign-provisioner", "another-provisioner", f.order.AccountID, old.Raw},
		{"missing-leaf", f.order.ProvisionerID, f.order.AccountID, nil},
		{"truncated-leaf", f.order.ProvisionerID, f.order.AccountID, old.Raw[:len(old.Raw)-1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			create := func(registry.Assignment) error {
				t.Fatal("created order for an unverified predecessor")
				return nil
			}
			err := f.instance.auth.AssignAuthenticatedACMEReplacement(t.Context(), tc.provisioner, tc.account, tc.leaf, create)
			require.Error(t, err)
		})
	}
}
