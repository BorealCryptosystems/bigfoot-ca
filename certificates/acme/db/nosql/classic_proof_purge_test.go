//go:build go1.27

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	storeapi "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// Exercise the terminal purge transaction against an actual local issuance.
// The caller's wall-clock retention gate is separately covered by
// TestBoundOrderTerminalRetention; this test does not wait thirty days.
func TestClassicTerminalProofPurge(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		for _, mode := range []string{"local", "managed", "managed-excess", "managed-initial-limit"} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				var extra []authority.Option
				var assignment registry.Assignment
				var journal *registry.Store
				if mode != "local" {
					var runtime *authority.IssuerRuntime
					runtime, assignment, journal = purgeIssuerRuntime(t)
					extra = append(extra, authority.WithIssuerRuntime(runtime))
				}
				ca, provider := newClassicOrderAuthorityForEngine(t, engine, extra...)
				owner := ca.GetDatabase().(*certdb.DB)
				store, err := newMigratedACMEStore(t, owner.DB)
				require.NoError(t, err)
				account := newBoundAccountTestAccount(t, provider.GetID())
				require.NoError(t, store.CreateAccount(t.Context(), account))
				order, authzs := newReplacementTestOrder(account)
				order.Replaces = ""
				if mode == "managed-excess" {
					order.NotBefore = time.Now().UTC().Truncate(time.Second)
					order.NotAfter = order.NotBefore.Add(25 * time.Hour)
				}
				// Persist a synthetic authorization in the real store. This test
				// qualifies issuance and retention, not DNS validation.
				if mode != "local" {
					order.Assignment = &assignment
					order.InitialPolicyJSON, err = provider.CaptureOrderPolicy()
					require.NoError(t, err)
					if mode == "managed-initial-limit" {
						initial, parseErr := provisioner.ParseACMEOrderPolicy(order.InitialPolicyJSON)
						require.NoError(t, parseErr)
						initial.MaxDuration = 23 * time.Hour
						order.InitialPolicyJSON, err = json.Marshal(initial)
						require.NoError(t, err)
					}
					require.NoError(t, store.CreateBoundOrder(t.Context(), order, authzs))
					az, err := store.GetAuthorization(t.Context(), order.AuthorizationIDs[0])
					require.NoError(t, err)
					az.Status = acme.StatusValid
					require.NoError(t, store.UpdateValidatedAuthorization(t.Context(), az))
					require.NoError(t, order.UpdateStatus(t.Context(), store))
				} else {
					authzs[0].Status = acme.StatusValid
					authzs[0].Challenges = nil
					require.NoError(t, store.CreateAuthorization(t.Context(), authzs[0]))
					order.AuthorizationIDs = []string{authzs[0].ID}
					order.Status = acme.StatusReady
					require.NoError(t, store.CreateOrder(t.Context(), order))
				}
				require.Equal(t, acme.StatusReady, order.Status)
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"example.test"}}, key)
				require.NoError(t, err)
				csr, err := x509.ParseCertificateRequest(der)
				require.NoError(t, err)
				if mode != "local" {
					request, err := apiv1.ParseSignatureRequest(der, composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
					require.NoError(t, err)
					err = order.FinalizeBound(t.Context(), store, request, ca, provider)
					if mode == "managed-excess" || mode == "managed-initial-limit" {
						require.ErrorContains(t, err, "authorized maximum certificate duration")
						entries, _, readErr := journal.Entries(registry.ByAccount(sha256.Sum256([]byte(order.AccountID))), 0, 10)
						require.NoError(t, readErr)
						require.Empty(t, entries)
						require.Empty(t, order.CertificateID)
						return
					}
					require.NoError(t, err)
				} else {
					require.NoError(t, order.Finalize(t.Context(), store, csr, ca, provider))
				}
				certificate, err := store.GetCertificate(t.Context(), order.CertificateID)
				require.NoError(t, err)
				require.NoError(t, certificate.Leaf.CheckSignatureFrom(certificate.Intermediates[0]))
				checkReceipt := func() {
					t.Helper()
					if journal == nil {
						return
					}
					record, err := journal.ByIntent(registry.ACME, sha256.Sum256([]byte(order.ID)), sha256.Sum256([]byte(order.AccountID)))
					require.NoError(t, err)
					require.Equal(t, certificate.Leaf.SerialNumber.String(), record.Request.Serial)
					receipt, err := journal.Receipt(record.ID)
					require.NoError(t, err)
					require.Equal(t, certificate.Leaf.Raw, receipt.Leaf)
				}
				checkReceipt()
				snapshot, err := store.loadOrderV3(t.Context(), order.ID)
				require.NoError(t, err)
				require.NotNil(t, snapshot.retainUntil)
				require.GreaterOrEqual(t, snapshot.retainUntil.Sub(*snapshot.terminalAt), 30*24*time.Hour)
				_, err = store.CleanupRetainedOrdersV3(t.Context(), 64)
				require.NoError(t, err)
				_, err = store.GetOrder(t.Context(), order.ID)
				require.NoError(t, err, "valid minimum retention was bypassed")
				for i := 0; i < 3; i++ {
					_, err := store.CleanupOrderV3OrphanDetails(t.Context(), 64)
					require.NoError(t, err)
				}
				snapshot, err = store.loadOrderV3(t.Context(), order.ID)
				require.NoError(t, err)
				indexKey, err := accountOrderIndexKey(snapshot)
				require.NoError(t, err)
				leafKey := []byte(certificate.Leaf.SerialNumber.String())
				originalLeaf, err := owner.Get(classicSQLCALeafTable, leafKey)
				require.NoError(t, err)
				require.NoError(t, owner.Del(classicSQLCALeafTable, leafKey))
				rejected := new(database.Tx)
				_, err = store.deleteRetainedOrderV3Tx(t.Context(), rejected, snapshot, indexKey)
				require.Error(t, err, "missing permanent CA proof must prevent purge")
				// No speculative transaction is executed after an error.
				require.NoError(t, owner.Set(classicSQLCALeafTable, leafKey, originalLeaf))
				eligible, deadline, err := store.retainedOrderV3CanDelete(t.Context(), snapshot, snapshot.retainUntil.Add(time.Second))
				require.NoError(t, err)
				require.True(t, eligible)
				require.Equal(t, *snapshot.retainUntil, deadline)
				tx := new(database.Tx)
				tx.Cmp(orderV3MetaTable, orderV3CompleteKey, orderV3CompleteValue)
				tx.Cmp(orderStateV3Table, []byte(order.ID), snapshot.stateRaw)
				tx.Cmp(accountOrderPageV3Table, indexKey, snapshot.indexRaw)
				deleted, err := store.deleteRetainedOrderV3Tx(t.Context(), tx, snapshot, indexKey)
				require.NoError(t, err)
				require.True(t, deleted)
				require.NoError(t, normalizeOrderV3CleanupTx(tx))
				require.NoError(t, owner.Update(tx))
				for _, table := range [][]byte{orderCoreV3Table, orderStateV3Table, classicFinalizationTable, classicFinalizationResultTable, classicFinalizationStartedTable} {
					_, err := owner.Get(table, []byte(order.ID))
					require.True(t, storeapi.IsErrNotFound(err))
				}
				kept, err := store.GetCertificate(t.Context(), order.CertificateID)
				require.NoError(t, err)
				require.Equal(t, certificate.Leaf.Raw, kept.Leaf.Raw)
				durable, err := owner.GetCertificate(certificate.Leaf.SerialNumber.String())
				require.NoError(t, err)
				require.Equal(t, certificate.Leaf.Raw, durable.Raw)
				_, err = owner.GetCertificateData(certificate.Leaf.SerialNumber.String())
				require.NoError(t, err)
				checkReceipt()
			})
		}
	}
}
