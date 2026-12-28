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
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func TestProtocolForeignPredecessorHTTP(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	leaf, replaces := protocolPredecessor(t, &f)
	foreign, err := NewACMEClientWithAccountAlgorithmContext(t.Context(), f.instance.acmePublicURL+"/"+boundProvisioner+"/directory", nil, jose.ES256, WithRootFile(f.instance.config.Root[0]))
	require.NoError(t, err)
	t.Cleanup(foreign.client.CloseIdleConnections)
	raw, err := json.Marshal(map[string]any{"identifiers": f.order.Identifiers, "replaces": replaces})
	require.NoError(t, err)
	_, err = foreign.NewTrackedOrderContext(t.Context(), raw)
	var problem *GenericACMEProblemError
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:malformed", problem.Type)
	require.Equal(t, 400, problem.HTTPStatus)
	foreignID := path.Base(foreign.AccountURL())
	orders, err := f.db.GetAllOrdersByAccountID(t.Context(), foreignID)
	require.NoError(t, err)
	require.Empty(t, orders)
	protocolReceiptCount(t, &f, foreignID, 0)
	protocolReceiptCount(t, &f, f.order.AccountID, 1)
	// The foreign refusal cannot reserve the legitimate account's predecessor.
	protocolReadyOrder(t, &f, f.public.client, leaf.DNSNames, replaces)
}

func TestProtocolCompromisedPredecessorHTTP(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := "same-key-denied"
		if changed {
			name = "new-key-allowed"
		}
		t.Run(name, func(t *testing.T) {
			f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
			leaf, replaces := protocolPredecessor(t, &f)
			protocolRights(t, &f, decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow}, false)
			// A real authorized revocation transaction establishes the precondition.
			// The successor then crosses the complete HTTPS/JWS finalization path.
			forbidTestSubject(t, f.instance, f.issuer.guard, f.issuer.store, leaf.RawSubjectPublicKeyInfo, f.order.ProvisionerID, f.order.AccountID)
			order, location := protocolReadyOrder(t, &f, f.public.client, leaf.DNSNames, replaces)
			csr := f.csr
			if changed {
				csr = protocolCSR(t, leaf.DNSNames...)
			}
			err := f.public.client.FinalizeOrderContext(t.Context(), order.FinalizeURL, csr)
			stored, readErr := f.db.GetOrder(t.Context(), path.Base(location))
			require.NoError(t, readErr)
			if !changed {
				var problem *acme.Error
				require.ErrorAs(t, err, &problem)
				require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
				require.Equal(t, acme.StatusReady, stored.Status)
				require.Empty(t, stored.CertificateID)
				_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(stored.ID)), sha256.Sum256([]byte(stored.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
				protocolReceiptCount(t, &f, stored.AccountID, 1)
				return
			}
			require.NoError(t, err)
			require.Equal(t, acme.StatusValid, stored.Status)
			receipt, err := f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(stored.ID)), sha256.Sum256([]byte(stored.AccountID)))
			require.NoError(t, err)
			require.Equal(t, registry.Issue, receipt.Request.Operation)
			prior, err := f.issuer.store.ByLeaf(leaf.Raw)
			require.NoError(t, err)
			require.Equal(t, prior.ID, receipt.Request.Previous)
			protocolReceiptCount(t, &f, stored.AccountID, 2)
		})
	}
}
