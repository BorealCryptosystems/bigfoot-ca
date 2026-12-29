// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/stretchr/testify/require"
)

func TestMTCSharedOwnerGeneration(t *testing.T) {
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
				}, func(cfg *config.Config) {
					cfg.MTC.TransportTimeout = &provisioner.Duration{Duration: 300 * time.Second}
				}, inspectMTCSharedOwnerGeneration, nil, nil)
		})
	}
}

func inspectMTCSharedOwnerGeneration(t *testing.T, instance *CA, startup error,
	cfg *config.Config, _ mtcOptions, _ []net.Listener,
) {
	t.Helper()
	require.NoError(t, startup)
	participant, err := instance.MTCParticipant()
	require.NoError(t, err)
	id, err := participant.MTCIdentity()
	require.NoError(t, err)
	peer := newMTCPeerRegistry(t)
	guard, err := registry.NewGuardWithMTC([]*registry.Store{peer.store},
		[]registry.MTCParticipant{participant}, 300*time.Second, 16)
	require.NoError(t, err)
	require.NoError(t, instance.BindMTCAppendGuard(t.Context(), guard))
	engine := instance.mtc.runtime.Issuer
	template, spki := mtcAppendSubject(t)
	first := sha256.Sum256([]byte("original owner append"))
	index, err := engine.SubmitContext(t.Context(), first, template, spki)
	require.NoError(t, err)
	require.Zero(t, index)
	store, ok := instance.auth.GetDatabase().(*authoritydb.DB)
	require.True(t, ok)
	oldEffects, err := store.NewMTCSQLEffectClaimer(authorityRoleTable)
	require.NoError(t, err)
	replacement, err := authoritydb.OpenForRole(cfg.DB)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, replacement.Shutdown()) })
	require.Error(t, activateSQLMTCOwner(replacement, cfg, &options{}),
		"a second live writer cannot acquire the existing owner's session")
	require.NoError(t, store.AuthorityFenceHealth())
	require.NoError(t, store.ReleaseSQLAuthorityFence())
	require.NoError(t, activateSQLMTCOwner(replacement, cfg, &options{}))
	require.NoError(t, replacement.EnableSQLMTCContinuity(id.Origin,
		authorityRoleTable, authoritySQLContinuityKey))
	require.NoError(t, replacement.AuthorityFenceHealth())
	newEffects, err := replacement.NewMTCSQLEffectClaimer(authorityRoleTable)
	require.NoError(t, err)
	require.Equal(t, oldEffects.Generation()+1, newEffects.Generation())
	limit := instance.mtc.options.Runtime.Trust.Limits.MaxCertificateBytes
	journal, err := ledger.OpenNoSQLJournal(replacement, id.Origin, cfg.MTC.MaxEntries, limit, limit)
	require.NoError(t, err)
	oldIndex, oldEntry, oldPayload, found, err := journal.LookupIssuance(first, limit, limit)
	require.NoError(t, err)
	require.True(t, found)
	require.Zero(t, oldIndex)
	before, err := journal.State()
	require.NoError(t, err)
	require.EqualValues(t, 1, before.Size)
	second := sha256.Sum256([]byte("next owner append"))
	entry, payload, err := certificate.BuildEntry(template, spki, cfg.MTC.CAID,
		cfg.MTC.LogNumber, before.Size, instance.mtc.options.Runtime.Trust.Limits)
	require.NoError(t, err)
	stale, err := ledger.AppendEffectClaim(oldEffects.Generation(), second, before.Size, entry, payload)
	require.NoError(t, err)
	require.ErrorIs(t, newEffects.Claim(stale), effect.ErrInvalid, "a valid new session cannot bless an old generation")
	_, err = journal.AppendFencedIssuance(newEffects, stale, second, before.Size, entry, payload)
	require.ErrorIs(t, err, ledger.ErrConflict)
	_, err = engine.SubmitContext(t.Context(), second, template, spki)
	require.ErrorContains(t, err, "MTC SQL authority lease is closed",
		"the retained old issuer cannot use the new owner's session")
	after, err := journal.State()
	require.NoError(t, err)
	require.Equal(t, before, after)
	_, _, _, found, err = journal.LookupIssuance(second, limit, limit)
	require.NoError(t, err)
	require.False(t, found)

	// The same new operation succeeds with the actual new owner, a new claim
	// and the unchanged local key guard. No old effect is resumed or replayed.
	// This exercises the journal/effect SDK, not a replacement CA's Issuer.
	claim, err := ledger.AppendEffectClaim(newEffects.Generation(), second, before.Size, entry, payload)
	require.NoError(t, err)
	require.NoError(t, newEffects.Claim(claim))
	key, err := identity.ParseSPKI(spki)
	require.NoError(t, err)
	require.NoError(t, guard.WithMTCAppend(t.Context(), id.Domain, key, func() error {
		var err error
		index, err = journal.AppendFencedIssuance(newEffects, claim, second, before.Size, entry, payload)
		return err
	}))
	require.Equal(t, before.Size, index)
	result, err := json.Marshal(struct {
		Version       int      `json:"version"`
		Status        string   `json:"status"`
		Index         uint64   `json:"index"`
		EntryDigest   [32]byte `json:"entryDigest"`
		PayloadDigest [32]byte `json:"payloadDigest"`
	}{
		Version: 2, Status: "appended", Index: index,
		EntryDigest: sha256.Sum256(entry), PayloadDigest: sha256.Sum256(payload),
	})
	require.NoError(t, err)
	require.NoError(t, newEffects.Complete(claim, result))
	storedIndex, storedEntry, storedPayload, found, err := journal.LookupIssuance(second, limit, limit)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, index, storedIndex)
	require.Equal(t, entry, storedEntry)
	require.Equal(t, payload, storedPayload)
	_, err = journal.AppendFencedIssuance(newEffects, claim, second, index, entry, payload)
	require.Error(t, err, "a completed append claim cannot be executed again")
	after, err = journal.State()
	require.NoError(t, err)
	require.EqualValues(t, 2, after.Size)
	_, preservedEntry, preservedPayload, found, err := journal.LookupIssuance(first, limit, limit)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, oldEntry, preservedEntry)
	require.Equal(t, oldPayload, preservedPayload)
}
