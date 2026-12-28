// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// Capture only the real logger output; every business component remains real.
type recoveryNoticeLog struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (l *recoveryNoticeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buffer.Write(p)
}

func captureRecoveryNotices(t *testing.T) *recoveryNoticeLog {
	t.Helper()
	old := log.Writer()
	target := new(recoveryNoticeLog)
	log.SetOutput(target)
	t.Cleanup(func() { log.SetOutput(old) })
	return target
}

func (l *recoveryNoticeLog) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buffer.Reset()
}

func (l *recoveryNoticeLog) lines() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var result strings.Builder
	for _, line := range strings.Split(l.buffer.String(), "\n") {
		if strings.Contains(line, "ACME bound recovery ") {
			result.WriteString(line)
			result.WriteByte('\n')
		}
	}
	return result.String()
}

func assertRecoveryNotice(t *testing.T, captured *recoveryNoticeLog, order *acme.Order, cause string) {
	t.Helper()
	lines := captured.lines()
	require.Equal(t, 1, strings.Count(lines, "order="+order.ID+" cause="+cause+"\n"), lines)
	require.NotContains(t, lines, order.AccountID)
	require.NotContains(t, lines, order.ProvisionerID)
	require.NotContains(t, lines, "PRIVATE")
	require.NotContains(t, lines, "registry:")
	require.NotContains(t, lines, "BEGIN CERTIFICATE")
}

func TestBoundClassicStartupNotices(t *testing.T) {
	for _, cause := range []string{"reservation-without-departure", "departure-without-registry-intent",
		"result-awaiting-publication", "delivery-withheld", "result-late", "effect-uncertain"} {
		t.Run(cause, func(t *testing.T) {
			f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
			if cause == "result-late" {
				f.expiringOrder(t)
				f.afterBegin = func() { waitPastACMEExpiry(t, f.order.ExpiresAt) }
			}
			if cause == "reservation-without-departure" || cause == "departure-without-registry-intent" {
				intent, digest := f.reserveOnly(t)
				if cause == "departure-without-registry-intent" {
					require.NoError(t, f.db.BeginClassicLocalSigning(t.Context(), intent, digest))
				}
			} else {
				if cause == "effect-uncertain" {
					f.cancelAfterBegin = true
				}
				f.interruptResult = errors.New("test cut after real signing")
				f.sign(t, true)
				if cause == "delivery-withheld" {
					forbidTestSubject(t, f.instance, f.issuer.guard, f.issuer.store, f.csr.RawSubjectPublicKeyInfo, f.order.ProvisionerID, f.order.AccountID)
				}
			}
			captured := captureRecoveryNotices(t)
			f.reopen(t)
			// No HTTP read has occurred after restart.
			assertRecoveryNotice(t, captured, f.order, cause)
			stored, err := f.db.GetOrder(t.Context(), f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusProcessing, stored.Status)
			require.Empty(t, stored.CertificateID)
			if cause == "reservation-without-departure" || cause == "departure-without-registry-intent" {
				_, err = f.issuer.store.ByIntent(registry.ACME,
					sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
				require.ErrorIs(t, err, registry.ErrMissing)
			}
		})
	}
}

func TestBoundPoPStartupAndSweepNotices(t *testing.T) {
	for _, cause := range []string{"departure-without-registry-intent", "delivery-withheld", "result-late", "effect-uncertain"} {
		t.Run(cause, func(t *testing.T) {
			f := newBoundPoPFixture(t, mlkem.MLKEM768)
			cut := "before-journal"
			if cause == "departure-without-registry-intent" {
				cut = "after-claim"
			}
			if cause == "effect-uncertain" {
				cut = "cancel-after-claim"
			}
			if cause == "result-late" {
				f.expiring(t)
				f.afterClaim = func() { waitPastACMEExpiry(t, f.order.ExpiresAt) }
			}
			raw, _ := f.cut(t, cut)
			if cause == "delivery-withheld" {
				forbidTestSubject(t, f.instance, f.issuer.guard, f.issuer.store, f.spki, f.order.ProvisionerID, f.order.AccountID)
			}
			captured := captureRecoveryNotices(t)
			f.restart(t)
			// Startup and repeated actual sweeps require no client GET.
			for range 2 {
				require.NoError(t, f.db.RecoverBoundPoPBatch(t.Context(), 0,
					f.instance.config.ACMEPoP.MaxActiveOrders, f.instance.auth))
			}
			assertRecoveryNotice(t, captured, f.order, cause)
			stored, err := f.db.GetOrder(t.Context(), f.order.ID)
			require.NoError(t, err)
			require.Equal(t, acme.StatusProcessing, stored.Status)
			require.Empty(t, stored.CertificateID)
			reserved, err := f.issuer.store.ByIntent(registry.ACME,
				sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
			if cause == "effect-uncertain" {
				require.NoError(t, err)
				_, err = f.issuer.store.Receipt(reserved.ID)
				require.Error(t, err)
			} else if len(raw) == 0 {
				require.ErrorIs(t, err, registry.ErrMissing)
			} else {
				require.NoError(t, err)
				result, err := f.issuer.store.Receipt(reserved.ID)
				require.NoError(t, err)
				require.Equal(t, raw[0], result.Leaf)
			}
		})
	}
}

// The startup reporter must not turn a mismatched departure into an ordinary
// pending condition. Repairing this synthetic record restores the original cut.
func TestBoundStartupNoticeRejectsCorruptDeparture(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	intent, digest := f.reserveOnly(t)
	require.NoError(t, f.db.BeginClassicLocalSigning(t.Context(), intent, digest))
	owner := f.instance.auth.GetDatabase().(*certdb.DB)
	table, key := []byte("classic_finalization_started_v1"), []byte(f.order.ID)
	original, err := owner.Get(table, key)
	require.NoError(t, err)
	var departure struct {
		Version      int      `json:"version"`
		OrderID      string   `json:"orderId"`
		IntentDigest [32]byte `json:"intentDigest"`
	}
	require.NoError(t, json.Unmarshal(original, &departure))
	departure.IntentDigest = sha256.Sum256([]byte("different public intent"))
	changed, err := json.Marshal(departure)
	require.NoError(t, err)
	require.NoError(t, owner.Set(table, key, changed))
	captured := captureRecoveryNotices(t)
	err = f.db.ReportBoundClassicRecovery(t.Context(), f.instance.auth)
	require.ErrorContains(t, err, "departure differs from intent")
	require.Empty(t, captured.lines())
	require.NoError(t, owner.Set(table, key, original))
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, f.db.ReportBoundClassicRecovery(cancelled, f.instance.auth), context.Canceled)
	require.Empty(t, captured.lines())
	require.NoError(t, f.db.ReportBoundClassicRecovery(t.Context(), f.instance.auth))
	assertRecoveryNotice(t, captured, f.order, "departure-without-registry-intent")
}

// The observer runs while the real PoP finalizer owns the order. That live
// activity is not a lost effect and must not enter the diagnostic dedup cache.
func TestBoundPoPActiveFinalizerNotUncertain(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	captured := captureRecoveryNotices(t)
	observed := false
	f.afterClaim = func() {
		observed = true
		require.NoError(t, f.db.RecoverBoundPoPBatch(t.Context(), 0,
			f.instance.config.ACMEPoP.MaxActiveOrders, f.instance.auth))
		require.Empty(t, captured.lines())
	}
	f.cut(t, "cancel-after-claim")
	require.True(t, observed)
	// Reuse the same database and its diagnostic deduplication cache first.
	// Restart alone would erase that cache and could hide incorrect suppression.
	require.NoError(t, f.db.RecoverBoundPoPBatch(t.Context(), 0,
		f.instance.config.ACMEPoP.MaxActiveOrders, f.instance.auth))
	assertRecoveryNotice(t, captured, f.order, "effect-uncertain")
	captured.reset()
	f.restart(t)
	assertRecoveryNotice(t, captured, f.order, "effect-uncertain")
}

func TestBoundClassicRecoveryInspectionDoesNotRelease(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) {
			f := newPreparedACMEBackendFixture(t, decision.Allow, decision.Allow, nil, engine)
			f.interruptResult = errors.New("cut after the adapter received the original result")
			f.sign(t, true)
			reserved, err := f.issuer.store.ByIntent(registry.ACME,
				sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
			require.NoError(t, err)
			before, err := f.issuer.guard.Observe(f.issuer.store, reserved.ID)
			require.NoError(t, err)
			require.Equal(t, registry.EffectIssued, before.State)
			// The native adapter has already received the result. Inspection
			// must preserve that audit fact, including after a new prohibition.
			require.Equal(t, registry.DeliveryRecorded, before.Delivery)
			captured := captureRecoveryNotices(t)
			require.NoError(t, f.db.ReportBoundClassicRecovery(t.Context(), f.instance.auth))
			assertRecoveryNotice(t, captured, f.order, "result-awaiting-publication")
			after, err := f.issuer.guard.Observe(f.issuer.store, reserved.ID)
			require.NoError(t, err)
			require.Equal(t, before, after)
			forbidTestSubject(t, f.instance, f.issuer.guard, f.issuer.store, f.csr.RawSubjectPublicKeyInfo, f.order.ProvisionerID, f.order.AccountID)
			require.NoError(t, f.db.ReportBoundClassicRecovery(t.Context(), f.instance.auth))
			assertRecoveryNotice(t, captured, f.order, "delivery-withheld")
			after, err = f.issuer.guard.Observe(f.issuer.store, reserved.ID)
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}
