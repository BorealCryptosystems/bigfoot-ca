// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func snapshotMTCJournal(t *testing.T, cfg *config.Config) map[string][]byte {
	t.Helper()
	store, err := openRoleStore(cfg.DB, false)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Shutdown()) }()
	rows := make(map[string][]byte)
	var after []byte
	for {
		page, err := store.ListPage(ledger.NoSQLJournalTable(), after, 8, database.MaxListPageValueBytes)
		require.NoError(t, err)
		if len(page) == 0 {
			return rows
		}
		for _, entry := range page {
			if !bytes.Equal(entry.Key, []byte("journal-domain-v1")) {
				rows[string(entry.Key)] = bytes.Clone(entry.Value)
			}
		}
		after = bytes.Clone(page[len(page)-1].Key)
	}
}

func TestMTCIdentityBindingPreservesIssuedProofs(t *testing.T) {
	runConfiguredMTCServiceCaseWithStopHook(t, nil, func(cfg *config.Config) {
		cfg.CRL = &config.CRLConfig{
			Enabled:       true,
			CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute},
		}
	}, nil, func(t *testing.T, cfg *config.Config, server tls.Certificate, leaf []byte) {
		before := snapshotMTCJournal(t, cfg)
		require.Greater(t, len(before), 10, "exercise a populated journal, not genesis alone")
		legacyMTCIdentityFixture(t, cfg)
		result, err := BindLegacyMTCIdentity(t.Context(), cfg, uuid.MustParse(cfg.AuthorityConfig.AuthorityID))
		require.NoError(t, err)
		require.NotEqual(t, uuid.Nil, result.Journal.Domain)
		require.Equal(t, before, snapshotMTCJournal(t, cfg), "only identity metadata may change")
		reopened, err := New(cfg, WithTLSConfig(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{server},
		}))
		require.NoError(t, err)
		observed, err := reopened.MTCParticipant()
		require.NoError(t, err)
		identity, err := observed.MTCIdentity()
		require.NoError(t, err)
		require.Equal(t, result.Journal.Domain, identity.Domain)
		done := make(chan error, 1)
		go func() { done <- reopened.Run() }()
		defer func() {
			require.NoError(t, reopened.Stop())
			require.ErrorIs(t, <-done, http.ErrServerClosed)
		}()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for !reopened.mtc.gate.available() {
			select {
			case runErr := <-done:
				done <- runErr
				t.Fatalf("MTC restart stopped before becoming available: %v", runErr)
			case <-t.Context().Done():
				t.Fatal(t.Context().Err())
			case <-ticker.C:
			}
		}
		_, err = reopened.mtc.gate.VerifyMTCLifecyclePrevious(t.Context(), leaf)
		require.NoError(t, err, "previously emitted certificate and its proofs must remain valid")
	})
}
