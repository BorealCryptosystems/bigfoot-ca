// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"net"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestMTCSharedAppendGuard(t *testing.T) {
	for _, backend := range []struct {
		name   string
		prefix string
	}{
		{name: "postgresql", prefix: "BIGFOOT_MTC_SQL_TEST_POSTGRES_"},
		{name: "mysql", prefix: "BIGFOOT_MTC_SQL_TEST_MYSQL_"},
	} {
		t.Run(backend.name, func(t *testing.T) {
			if os.Getenv(backend.prefix+"INIT_DSN") == "" {
				t.Skip("requires isolated real shared stores")
			}
			runConfiguredMTCServiceCaseWithMirrorHook(t,
				func(t *testing.T, cfg *config.Config) {
					prepareRealMTCSQLConfig(t, cfg, backend.name, backend.prefix)
				}, nil, inspectMTCSharedAppendGuard, nil, nil)
		})
	}
}

func inspectMTCSharedAppendGuard(t *testing.T, instance *CA, startup error,
	_ *config.Config, _ mtcOptions, _ []net.Listener,
) {
	t.Helper()
	require.NoError(t, startup)
	require.NotNil(t, instance)
	require.True(t, instance.mtc.sqlFenced)
	participant, err := instance.MTCParticipant()
	require.NoError(t, err)
	id, err := participant.MTCIdentity()
	require.NoError(t, err)
	peer := newMTCPeerRegistry(t)
	guard, err := registry.NewGuardWithMTC([]*registry.Store{peer.store},
		[]registry.MTCParticipant{participant}, 300*time.Second, 16)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, instance.BindMTCAppendGuard(ctx, guard), context.Canceled)
	require.NoError(t, instance.BindMTCAppendGuard(t.Context(), guard))
	require.ErrorIs(t, instance.BindMTCAppendGuard(t.Context(), guard), issuer.ErrInvalid)
	require.ErrorIs(t, guard.CheckMTCJournal(t.Context(), uuid.New()), registry.ErrMissing)
	engine := instance.mtc.runtime.Issuer
	template, spki := mtcAppendSubject(t)
	request := sha256.Sum256([]byte("authorized shared append"))
	index, err := engine.SubmitContext(t.Context(), request, template, spki)
	require.NoError(t, err)
	require.Zero(t, index)
	before, err := instance.mtc.runtime.Journal.State()
	require.NoError(t, err)
	require.EqualValues(t, 1, before.Size)
	index, err = engine.SubmitContext(t.Context(), request, template, spki)
	require.NoError(t, err)
	require.Zero(t, index, "observation of an existing tuple cannot append again")
	changed := *template
	changed.DNSNames = []string{"foreign.example.test"}
	_, err = engine.SubmitContext(t.Context(), request, &changed, spki)
	require.ErrorIs(t, err, ledger.ErrConflict)
	for _, key := range []identity.PublicKey{id.CA, id.Mirror} {
		request := sha256.Sum256(key.RawDER())
		_, err = engine.SubmitContext(t.Context(), request, template, key.RawDER())
		require.ErrorIs(t, err, registry.ErrConflict)
		limit := instance.mtc.options.Runtime.Trust.Limits.MaxCertificateBytes
		_, _, _, found, err := instance.mtc.runtime.Journal.LookupIssuance(
			request, limit, limit)
		require.NoError(t, err)
		require.False(t, found, "a refused key must not reserve a journal position")
	}
	_, err = engine.SubmitContext(ctx, sha256.Sum256([]byte("canceled shared append")), template, spki)
	require.ErrorIs(t, err, context.Canceled)
	after, err := instance.mtc.runtime.Journal.State()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.NoError(t, instance.Stop())
	require.Error(t, guard.CheckMTCJournal(t.Context(), id.Domain))
	require.Error(t, instance.BindMTCAppendGuard(t.Context(), guard))
}
