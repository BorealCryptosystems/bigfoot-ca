// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/stretchr/testify/require"
)

func TestNoSQLFamilyCompletionPreflight(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			now := time.Now().UTC().Truncate(time.Second)
			public, _, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			spki, err := x509.MarshalPKIXPublicKey(public)
			require.NoError(t, err)
			options := familyRuntimeOptions(t, x, 1)
			opened, err := mtcruntime.PrepareLocalFamilyStores(t.Context(), options, x.family, x.views, x.config)
			require.NoError(t, err)
			request := [32]byte{87}
			_, err = opened.Issuer.SubmitContext(t.Context(), request, &x509.Certificate{
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
				DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, spki)
			require.NoError(t, err)
			_, err = opened.Worker.Step(t.Context())
			require.NoError(t, err)
			x.rotate(t, 1)
			check := func() error {
				return x.family.CheckClosedCompletions(t.Context(), now, 65535, 65535)
			}
			require.ErrorIs(t, check(), ledger.ErrIncompleteCompletion)
			der, err := opened.Issuer.Complete(t.Context(), request, now)
			require.NoError(t, err)
			trust := options.Trust
			trust.Now = now
			_, err = certificate.VerifyStandalone(der, trust)
			require.NoError(t, err)
			require.NoError(t, check())
			key := append([]byte{1, 0, 1, 'd'}, request[:]...)
			require.NoError(t, x.owner.Set(ledger.NoSQLJournalTable(), key, []byte("bad DER")))
			require.ErrorIs(t, check(), ledger.ErrCorrupt)
			require.NoError(t, x.owner.Set(ledger.NoSQLJournalTable(), key, der))
			x.reopen(t)
			require.NoError(t, check(), "durable completion survives actual reopening")
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			require.ErrorIs(t, x.family.CheckClosedCompletions(canceled, now, 65535, 65535), context.Canceled)
		})
	}
}

func TestNoSQLFamilyCompletionExpiredPages(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixtureCapacity(t, driver, 65)
			now := time.Now().UTC().Truncate(time.Second)
			var j *ledger.NoSQLJournal
			for index := uint64(0); index < 65; index++ {
				j = x.appendCertificateEntry(t, 1, index, now.Add(-time.Second))
			}
			x.publish(t, 1, j)
			x.rotate(t, 1)
			check := func() error {
				return x.family.CheckClosedCompletions(t.Context(), now, 65535, 65535)
			}
			require.NoError(t, check(), "expired unfinished leaves need no new signature")
			entry, err := j.Entry(0)
			require.NoError(t, err)
			request := sha256.Sum256(entry)
			key := append([]byte{1, 0, 1, 'i'}, request[:]...)
			intent, err := x.owner.Get(ledger.NoSQLJournalTable(), key)
			require.NoError(t, err)
			require.NoError(t, x.owner.Del(ledger.NoSQLJournalTable(), key))
			require.ErrorIs(t, check(), ledger.ErrCorrupt, "missing intent cannot imply completion")
			require.NoError(t, x.owner.Set(ledger.NoSQLJournalTable(), key, intent))
			derKey := append([]byte{1, 0, 1, 'd'}, request[:]...)
			require.NoError(t, x.owner.Set(ledger.NoSQLJournalTable(), derKey, []byte("partial")))
			require.ErrorIs(t, check(), ledger.ErrCorrupt, "expiry cannot conceal a partial completion")
			require.NoError(t, x.owner.Del(ledger.NoSQLJournalTable(), derKey))
			require.NoError(t, check())
		})
	}
}

func TestNoSQLFamilyCompletionEngagedACME(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			store, account := familyACMEStore(t, x)
			now := time.Now().UTC().Truncate(time.Second)
			// Bind an actual order before the append, exactly as the application does.
			public, _, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			spki, err := x509.MarshalPKIXPublicKey(public)
			require.NoError(t, err)
			entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
				NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
				DNSNames: []string{"example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
			}, spki, x.config.CAID, 1, 0, certificate.DefaultLimits())
			require.NoError(t, err)
			request := sha256.Sum256(entry)
			origin, err := certificate.LogOrigin(x.config.CAID, 1)
			require.NoError(t, err)
			order := familyACMEOrder(t, store, account, origin, request)
			unsubmitted := familyACMEOrder(t, store, account, origin, [32]byte{95})
			ref := ledger.ACMEOrderRef{
				Origin: origin, RequestID: request, CSRHash: order.MTC.CSRHash,
				OrderID: order.ID, AccountID: order.AccountID, ProvisionerID: order.ProvisionerID,
			}
			j, err := x.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			require.NoError(t, j.BindACMEOrder(ref, 1))
			_, err = j.AppendAuthorizedIssuance(request,
				func(uint64) ([]byte, []byte, error) { return entry, tbs, nil },
				func(uint64, []byte) error { return ledger.ErrConflict })
			require.NoError(t, err)
			x.publish(t, 1, j)
			x.rotate(t, 1)
			check := func() error {
				return x.family.CheckClosedCompletions(t.Context(), now, 65535, 65535)
			}
			require.ErrorIs(t, check(), ledger.ErrIncompleteCompletion)
			require.NoError(t, unsubmitted.UpdateStatus(t.Context(), store))
			require.Equal(t, acme.StatusInvalid, unsubmitted.Status)
			require.Empty(t, unsubmitted.CertificateID)
			require.NoError(t, order.UpdateStatus(t.Context(), store))
			require.Equal(t, acme.StatusProcessing, order.Status)
			require.ErrorIs(t, check(), ledger.ErrIncompleteCompletion,
				"a rejected reservation cannot retire a different appended issuance")
			refused := *order
			refused.Status = acme.StatusInvalid
			refused.Error = acme.NewError(acme.ErrorUnauthorizedType, "issuance rejected")
			require.Error(t, store.UpdateOrder(t.Context(), &refused),
				"the public update cannot terminate an engaged order")
			require.NoError(t, j.ForgetACMEOrder(ref))
			_, active, err := j.ACMEOrderByRequestID(request)
			require.NoError(t, err)
			require.False(t, active)
			require.ErrorIs(t, check(), ledger.ErrIncompleteCompletion,
				"missing completion locator is not terminal evidence")
			x.reopen(t)
			store, err = acmedb.NewForExistingAuthority(x.owner)
			require.NoError(t, err)
			stored, err := store.GetOrder(t.Context(), order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusProcessing, stored.Status)
			require.Equal(t, *order.MTC, *stored.MTC)
			require.ErrorIs(t, check(), ledger.ErrIncompleteCompletion)
			require.NoError(t, x.family.CheckClosedCompletions(t.Context(),
				now.Add(time.Hour+time.Second), 65535, 65535))
		})
	}
}
