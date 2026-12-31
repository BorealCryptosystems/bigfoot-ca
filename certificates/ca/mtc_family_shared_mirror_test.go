// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

func TestMTCSharedFamilyMirrorReplacement(t *testing.T) {
	for _, backend := range []struct {
		name, prefix string
		damage       []byte
	}{
		{"postgresql", "BIGFOOT_MTC_SQL_TEST_POSTGRES_", nil},
		{"mysql", "BIGFOOT_MTC_SQL_TEST_MYSQL_", []byte{1}},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if os.Getenv(backend.prefix+"INIT_DSN") == "" {
				t.Skip("isolated real shared nosql stores required")
			}
			x := newMTCFamilyConfigurationCapacity(t, "bbolt", true, 2)
			prepareMTCSharedFamily(t, x, backend.name, backend.prefix)
			instance, err := New(x.config, WithPassword([]byte("password")), WithLocalStoreInitialization(false),
				WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{x.identity}}))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, instance.Stop()) })

			for _, listener := range x.reserved {
				require.NoError(t, listener.Close())
			}
			x.reserved = nil
			finished, stop := runMTCFamilyConfiguredCA(t, instance)
			certificateID, original, head, oldNote := issueSharedFamilyMirrorCertificate(t, x, instance, finished)
			waitMTCFamilyService(t, finished, func() bool {
				status, _, err := mtcFamilyHTTPRead(x.public, http.MethodGet, x.config.MTC.Public.PrefixURL+"/1/ldp?v=3&st=0&ed=1")
				require.NoError(t, err)
				return status == http.StatusOK
			})
			journal, err := instance.mtc.family.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			before, err := ledger.OpenLDPStore(journal)
			require.NoError(t, err)
			originalSelection, originalToken, err := before.LDPSelection(t.Context())
			require.NoError(t, err)
			require.NotEmpty(t, originalToken)
			require.False(t, originalSelection.Retired)
			stop()
			x.stopMirror()
			key, err := mldsa.GenerateKey(mldsa.MLDSA44())
			require.NoError(t, err)
			service := x.mirrorConfiguration
			service.MirrorID, service.MirrorPublic = []byte{9}, key.Public().(*mldsa.PublicKey).Bytes()
			service.MirrorSigningKey = filepath.Join(t.TempDir(), "replacement.pem")
			encoded, err := pemutil.Serialize(key, pemutil.WithPassword([]byte("password")))
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(service.MirrorSigningKey, pem.EncodeToMemory(encoded), 0600))
			wire, err := json.Marshal(service)
			require.NoError(t, err)
			note, err := PrepareMTCMirrorChange(t.Context(), x.config, wire, []byte("password"))
			require.NoError(t, err)
			next := copyMTCMirrorConfig(x.config)
			next.MTC.MirrorID, next.MTC.MirrorPublic = service.MirrorID, service.MirrorPublic
			require.NoError(t, verifyMTCMirrorChangeNote(next.MTC, head, note))
			_, err = ChangeMTCMirror(t.Context(), x.config, next, oldNote)
			require.ErrorContains(t, err, "does not authenticate the exact journal head")
			// Exercise each real engine offline through the existing NoSQL
			// API. Log 1 has versioned prefix 01 00 01 in the family view.
			alter := func(field string, data []byte) {
				t.Helper()
				store, err := openRoleStore(x.config.DB, false)
				require.NoError(t, err)
				defer func() { require.NoError(t, store.Shutdown()) }()
				table := ledger.NoSQLJournalTable()
				key := append([]byte{1, 0, 1}, field...)
				current, err := store.Get(table, key)
				require.NoError(t, err)
				require.Equal(t, originalToken, current)
				if data == nil {
					require.NoError(t, store.Del(table, key))
				} else {
					require.NoError(t, store.Set(table, key, data))
				}
			}
			alter("LDP-v3-receipt", nil)
			_, err = ChangeMTCMirror(t.Context(), x.config, next, note)
			require.ErrorIs(t, err, ledger.ErrCorrupt)
			repair, err := openRoleStore(x.config.DB, false)
			require.NoError(t, err)
			restoreErr := repair.Set(ledger.NoSQLJournalTable(), append([]byte{1, 0, 1}, "LDP-v3-receipt"...), originalToken)
			require.NoError(t, repair.Shutdown())
			require.NoError(t, restoreErr)
			alter("LDP-v3", backend.damage)
			changed, err := ChangeMTCMirror(t.Context(), x.config, next, note)
			require.NoError(t, err)
			require.Equal(t, head, changed.Head)
			_, err = ChangeMTCMirror(t.Context(), x.config, next, note)
			require.ErrorContains(t, err, "previous configuration differs from the durable role")
			service.Address = strings.TrimPrefix(next.MTC.MirrorURL, "https://")
			_, _, stopMirror := startMTCFamilyPeer(t, service)
			defer stopMirror()
			reopened, err := New(next, WithPassword([]byte("password")), WithLocalStoreInitialization(false),
				WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{x.identity}}))
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Stop()) }()

			current, _, err := reopened.mtc.family.current(t.Context())
			require.NoError(t, err)
			defer func() { require.NoError(t, current.Close()) }()
			after, err := ledger.OpenLDPStore(current.Journal)
			require.NoError(t, err)
			retired, retiredToken, err := after.LDPSelection(t.Context())
			require.NoError(t, err)
			require.NotEqual(t, originalToken, retiredToken)
			require.True(t, retired.Retired)
			require.Empty(t, retired.Note)
			require.Equal(t, originalSelection.Positions, retired.Positions)
			require.Equal(t, originalSelection.Extended, retired.Extended)
			retained, err := reopened.acmeDB.GetCertificate(t.Context(), certificateID)
			require.NoError(t, err)
			require.Equal(t, original, retained.Leaf.Raw)
			_, err = current.Worker.Step(t.Context())
			require.NoError(t, err, "the unchanged checkpoint remains usable after authorized replacement")
			oldName, err := certificate.Name(x.config.MTC.MirrorID)
			require.NoError(t, err)
			oldPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), x.config.MTC.MirrorPublic)
			require.NoError(t, err)
			_, originalSignature, err := cosign.ParseCheckpointNote(oldNote, head.Origin, oldName, oldPublic)
			require.NoError(t, err)
			newName, err := certificate.Name(next.MTC.MirrorID)
			require.NoError(t, err)
			newPublic := key.Public().(*mldsa.PublicKey)
			_, currentSignature, err := cosign.ParseCheckpointNote(note, head.Origin, newName, newPublic)
			require.NoError(t, err)
			receipt := sqlMirrorEffectResponse{Version: 2, State: head, Signature: originalSignature, Found: true}
			receiptWire, err := json.Marshal(receipt)
			require.NoError(t, err)
			history, found, err := current.Journal.(*ledger.NoSQLJournal).HistoricalMirror(t.Context(), x.config.MTC.MirrorID)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, head.Size, history.Through)
			beyondRetirement := head
			beyondRetirement.Size++
			_, _, _, err = mtcOriginalMirrorReceipt(t.Context(), current.Journal, beyondRetirement,
				receiptWire, newName, newPublic, currentSignature)
			require.ErrorIs(t, err, errMTCSQLCheckpointProof)
			missing := receipt
			missing.Signature.Name, err = certificate.Name([]byte{99})
			require.NoError(t, err)
			missingWire, err := json.Marshal(missing)
			require.NoError(t, err)
			_, _, _, err = mtcOriginalMirrorReceipt(t.Context(), current.Journal, head,
				missingWire, newName, newPublic, currentSignature)
			require.ErrorIs(t, err, errMTCSQLCheckpointProof)
			finishedAgain, stopAgain := runMTCFamilyConfiguredCA(t, reopened)
			defer stopAgain()
			_, _, nextHead, _ := issueSharedFamilyMirrorCertificate(t, x, reopened, finishedAgain)
			require.Equal(t, head.Size+1, nextHead.Size)
			waitMTCFamilyService(t, finishedAgain, func() bool {
				require.NoError(t, reopened.MTCServiceError())
				_, number, err := reopened.mtc.family.family.Current(t.Context())
				require.NoError(t, err)
				return number == 2
			})
			closed, selected, err := reopened.mtc.family.forNumber(t.Context(), 1)
			require.NoError(t, err)
			defer func() { require.NoError(t, closed.Close()) }()
			require.Equal(t, next.MTC.MirrorID, selected.Runtime.Trust.MirrorID)
			require.Equal(t, newPublic.Bytes(), selected.Runtime.Trust.MirrorPublic.Bytes())
			name, public, signature, err := mtcOriginalMirrorReceipt(t.Context(), closed.Journal, head,
				receiptWire, newName, selected.Runtime.Trust.MirrorPublic, currentSignature)
			require.NoError(t, err)
			require.Equal(t, oldName, name)
			require.Equal(t, originalSignature, signature)
			require.NoError(t, cosign.Verify(public, signature, head.Origin, 0, head.Size, head.Root))
			_, err = closed.Worker.Step(t.Context())
			require.NoError(t, err, "closed journal worker step remains usable after mirror replacement")
		})
	}
}

// Exercise the existing ACME completion binding and real private/public peers.
func issueSharedFamilyMirrorCertificate(t *testing.T, x *mtcFamilyConfigurationFixture, instance *CA, finished <-chan error) (string, []byte, checkpoint.State, []byte) {
	t.Helper()
	base := x.config.ACMEPublicURL + "/acme/mtc-test"
	client, err := NewACMEClient(base+"/directory", nil, WithTransport(x.public.Transport))
	require.NoError(t, err)
	store := instance.acmeDB.(*acmeNoSQL.DB)
	keyID, err := acme.KeyToID(client.Key)
	require.NoError(t, err)
	account, err := store.GetAccountByKeyID(t.Context(), keyID)
	require.NoError(t, err)
	orders := &mtcFamilyACMEFixture{runtime: &mtcFamilyRuntimeFixture{options: instance.mtc.options}, store: store, accountID: account.ID}
	order := orders.readyOrder(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	wire, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"example.test"}}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(wire)
	require.NoError(t, err)
	remote, err := client.FetchMTCOrderContext(t.Context(), base+"/order/"+order.ID, 65536)
	require.NoError(t, err)
	require.NoError(t, client.FinalizeMTCOrderContext(t.Context(), remote.FinalizeURL, csr))
	waitMTCFamilyService(t, finished, func() bool {
		require.NoError(t, instance.MTCServiceError())
		order, err = store.GetOrder(t.Context(), order.ID)
		require.NoError(t, err)
		require.NotEqual(t, acme.StatusInvalid, order.Status)
		return order.Status == acme.StatusValid
	})
	issued, err := store.GetCertificate(t.Context(), order.CertificateID)
	require.NoError(t, err)
	journal, err := instance.mtc.family.family.Journal(t.Context(), 1, 65535, 65535)
	require.NoError(t, err)
	head, note, found, err := journal.PublishedCheckpoint()
	require.NoError(t, err)
	require.True(t, found)
	waitMTCFamilyService(t, finished, func() bool {
		require.NoError(t, instance.MTCServiceError())
		status, published, err := mtcFamilyHTTPRead(x.public, http.MethodGet, x.config.MTC.Public.PrefixURL+"/1/checkpoint")
		require.NoError(t, err)
		return status == http.StatusOK && string(published) == string(note)
	})
	return order.CertificateID, issued.Leaf.Raw, head, note
}
