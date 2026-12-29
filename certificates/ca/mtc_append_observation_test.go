// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"net"
	"os"
	"testing"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/stretchr/testify/require"
)

func TestMTCLocalAppendObservation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			withRealMTCParticipantDriver(t, driver, func(t *testing.T, instance *CA, _ MTCParticipant, _ MTCIdentity) {
				checkMTCAppendObservation(t, instance.mtc.runtime.Issuer, instance.mtc.runtime.Journal)
			})
		})
	}
}

func TestMTCSharedAppendObservation(t *testing.T) {
	for _, backend := range []struct{ name, prefix string }{
		{"postgresql", "BIGFOOT_MTC_SQL_TEST_POSTGRES_"},
		{"mysql", "BIGFOOT_MTC_SQL_TEST_MYSQL_"},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if os.Getenv(backend.prefix+"INIT_DSN") == "" {
				t.Skip("requires isolated real shared nosql stores")
			}
			runConfiguredMTCServiceCaseWithMirrorHook(t, func(t *testing.T, cfg *config.Config) {
				prepareRealMTCSQLConfig(t, cfg, backend.name, backend.prefix)
			}, nil, inspectMTCSharedAppendObservation, nil, nil)
		})
	}
}

func inspectMTCSharedAppendObservation(t *testing.T, instance *CA, startup error,
	_ *config.Config, _ mtcOptions, _ []net.Listener,
) {
	t.Helper()
	require.NoError(t, startup)
	store, ok := instance.auth.GetDatabase().(*authoritydb.DB)
	require.True(t, ok)
	effects, err := store.NewMTCSQLEffectClaimer(authorityRoleTable)
	require.NoError(t, err)
	acmeStore, ok := instance.acmeDB.(*acmeNoSQL.DB)
	require.True(t, ok)
	journal := &mtcLostAppendAcknowledgement{Log: instance.mtc.runtime.Journal}
	engine, err := issuer.NewFenced(journal, instance.mtc.runtime.View,
		instance.mtc.options.Runtime.Mirror, instance.mtc.options.Runtime.Trust, effects,
		func(ctx context.Context, request [32]byte) (issuer.CompletionEffectClaimer, error) {
			ref, found, err := journal.ACMEOrderByRequestID(request)
			if err != nil {
				return nil, err
			}
			if !found {
				return nil, ledger.ErrConflict
			}
			return acmeStore.NewMTCCompletionEffectClaimer(ctx, ref, store, effects)
		})
	require.NoError(t, err)
	engine, err = engine.WithFencedWorker(instance.mtc.runtime.Worker)
	require.NoError(t, err)
	checkMTCAppendObservation(t, engine, journal)
	require.Equal(t, 1, journal.calls, "durable readback must not repeat an uncertain append")
}

func checkMTCAppendObservation(t *testing.T, engine *issuer.Issuer, journal issuer.Log) {
	t.Helper()
	template, spki := mtcAppendSubject(t)
	request := sha256.Sum256([]byte("observe exact durable append"))
	index, err := engine.SubmitContext(t.Context(), request, template, spki)
	require.NoError(t, err)
	require.Zero(t, index)
	before, err := journal.State()
	require.NoError(t, err)
	require.EqualValues(t, 1, before.Size)
	observed, err := engine.SubmitContext(t.Context(), request, template, spki)
	require.NoError(t, err)
	require.Equal(t, index, observed)
	changed := *template
	changed.DNSNames = []string{"foreign.example.test"}
	_, err = engine.SubmitContext(t.Context(), request, &changed, spki)
	require.ErrorIs(t, err, ledger.ErrConflict)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = engine.SubmitContext(ctx, sha256.Sum256([]byte("canceled append")), template, spki)
	require.ErrorIs(t, err, context.Canceled)
	after, err := journal.State()
	require.NoError(t, err)
	require.Equal(t, before, after)
}

// Only acknowledgement delivery is faulted, after the real nosql transaction.
// All reads, reservations and writes execute on the configured real stores.
type mtcLostAppendAcknowledgement struct {
	issuer.Log
	calls int
}

func (j *mtcLostAppendAcknowledgement) AppendFencedIssuance(effects effect.Claimer,
	claim effect.Claim, request [32]byte, index uint64, entry, payload []byte,
) (uint64, error) {
	j.calls++
	actual, err := j.Log.AppendFencedIssuance(effects, claim, request, index, entry, payload)
	if err != nil {
		return actual, err
	}
	return actual, ledger.ErrUncertain
}
