// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/json"
	"path"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func protocolOverlap(t *testing.T, f *preparedACMEFixture, allow bool) {
	t.Helper()
	head, err := f.issuer.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.issuer.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	raw, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
	require.NoError(t, err)
	var rules authority.IssuerPolicies
	require.NoError(t, json.Unmarshal(raw, &rules))
	for i := range rules.Certificates {
		rules.Certificates[i].AllowOverlap = allow
		rules.Certificates[i].Global = decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow}
	}
	f.issuer.changeListener(t, proposal.Spec, rules, []issuers.Source{f.issuer.source}, registry.Digest{})
}

func TestProtocolReplacementIdentitiesHTTP(t *testing.T) {
	for _, tc := range []struct {
		name         string
		mode         string
		names        []string
		createDenied bool
		wrongCSR     bool
		harden       bool
	}{
		{name: "default-exact", names: []string{"order.example.test"}},
		{name: "exact-addition-denied", names: []string{"order.example.test", "added.example.test"}, createDenied: true},
		{name: "overlap-addition", mode: "overlap", names: []string{"order.example.test", "added.example.test"}},
		{name: "overlap-disjoint-denied", mode: "overlap", names: []string{"other.example.test"}, createDenied: true},
		{name: "overlap-wrong-csr", mode: "overlap", names: []string{"order.example.test", "added.example.test"}, wrongCSR: true},
		{name: "overlap-hardened-before-finalize", mode: "overlap", names: []string{"order.example.test", "added.example.test"}, harden: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPreparedACMEPolicyFixture(t, decision.Allow, decision.Allow, func(p *provisioner.ACME) {
				p.ReplacementIdentifierPolicy = tc.mode
			})
			_, replaces := protocolPredecessor(t, &f)
			protocolOverlap(t, &f, tc.mode == "overlap")
			if tc.createDenied {
				ids := make([]acme.Identifier, len(tc.names))
				for i, name := range tc.names {
					ids[i] = acme.Identifier{Type: acme.DNS, Value: name}
				}
				raw, err := json.Marshal(map[string]any{"identifiers": ids, "replaces": replaces})
				require.NoError(t, err)
				_, err = f.public.client.NewTrackedOrderContext(t.Context(), raw)
				require.Error(t, err)
			} else {
				order, location := protocolReadyOrder(t, &f, f.public.client, tc.names, replaces)
				csr := protocolCSR(t, tc.names...)
				if tc.wrongCSR {
					csr = protocolCSR(t, "unrequested.example.test")
				}
				if tc.harden {
					protocolOverlap(t, &f, false)
				}
				err := f.public.client.FinalizeOrderContext(t.Context(), order.FinalizeURL, csr)
				stored, readErr := f.db.GetOrder(t.Context(), path.Base(location))
				require.NoError(t, readErr)
				if tc.wrongCSR || tc.harden {
					require.Error(t, err)
					require.Empty(t, stored.CertificateID)
					_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(stored.ID)), sha256.Sum256([]byte(stored.AccountID)))
					require.ErrorIs(t, err, registry.ErrMissing)
				} else {
					require.NoError(t, err)
					completed, err := f.public.client.GetOrderContext(t.Context(), location)
					require.NoError(t, err)
					require.Equal(t, acme.StatusValid, completed.Status)
					require.Equal(t, replaces, completed.Replaces)
					leaf, _, err := f.public.client.GetCertificateContext(t.Context(), completed.CertificateURL)
					require.NoError(t, err)
					require.ElementsMatch(t, tc.names, leaf.DNSNames)
				}
			}
			count := 2
			if tc.createDenied || tc.wrongCSR || tc.harden {
				count = 1
			}
			ids, _, err := f.issuer.store.Entries(registry.ByAccount(sha256.Sum256([]byte(f.order.AccountID))), 0, 10)
			require.NoError(t, err)
			require.Len(t, ids, count)
		})
	}
}
