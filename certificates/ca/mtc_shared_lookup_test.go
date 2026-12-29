// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

// Preserve the actual nosql read, but schedule the real producer between that
// read and its return. The writer uses the original store, not this reader.
type sharedMTCIntentRead struct {
	*authoritydb.DB
	key   []byte
	once  sync.Once
	after func()
}

func (r *sharedMTCIntentRead) GetBounded(bucket, key []byte, limit int) ([]byte, error) {
	value, err := r.DB.GetBounded(bucket, key, limit)
	if bytes.Equal(bucket, ledger.NoSQLJournalTable()) && bytes.Equal(key, r.key) {
		r.once.Do(r.after)
	}
	return value, err
}

func TestMTCSharedLookupAcrossAppend(t *testing.T) {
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
				}, inspectMTCSharedLookup, nil, nil)
		})
	}
}

func inspectMTCSharedLookup(t *testing.T, instance *CA, startup error,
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
	store, ok := instance.auth.GetDatabase().(*authoritydb.DB)
	require.True(t, ok)
	limit := instance.mtc.options.Runtime.Trust.Limits.MaxCertificateBytes
	for _, scenario := range []string{"absent", "concurrent-append", "orphan-payload"} {
		t.Run(scenario, func(t *testing.T) {
			request := sha256.Sum256([]byte(scenario))
			template, spki := mtcAppendSubject(t)
			before, err := instance.mtc.runtime.Journal.State()
			require.NoError(t, err)
			// The expected issuer binding comes from the configured public CA,
			// independently of the bytes returned by the journal reader.
			expected := *template
			expected.AuthorityKeyId = bytes.Clone(cfg.MTC.CAID)
			if der := instance.mtc.options.Runtime.Trust.CACertificateDER; len(der) != 0 {
				ca, err := x509.ParseCertificate(der)
				require.NoError(t, err)
				if len(ca.SubjectKeyId) != 0 {
					expected.AuthorityKeyId = bytes.Clone(ca.SubjectKeyId)
				}
			}
			entry, payload, err := certificate.BuildEntry(&expected, spki, cfg.MTC.CAID,
				cfg.MTC.LogNumber, before.Size, instance.mtc.options.Runtime.Trust.Limits)
			require.NoError(t, err)
			calls := 0
			probe := &sharedMTCIntentRead{
				DB: store, key: append([]byte{'i'}, request[:]...),
				after: func() {
					calls++
					if scenario == "concurrent-append" {
						index, err := instance.mtc.runtime.Issuer.SubmitContext(t.Context(), request, template, spki)
						require.NoError(t, err)
						require.Equal(t, before.Size, index)
					}
				},
			}
			reader, err := ledger.OpenNoSQLJournal(probe, id.Origin, cfg.MTC.MaxEntries, limit, limit)
			require.NoError(t, err)
			if scenario == "orphan-payload" {
				// Corrupt this disposable fixture through the real nosql handle,
				// without forging a successful read or modifying the journal head.
				require.NoError(t, store.DB.Set(ledger.NoSQLJournalTable(), append([]byte{'p'}, request[:]...), payload))
			}
			index, gotEntry, gotPayload, found, err := reader.LookupIssuance(request, limit, limit)
			require.Equal(t, 1, calls)
			switch scenario {
			case "absent":
				require.NoError(t, err)
				require.False(t, found)
			case "concurrent-append":
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, before.Size, index)
				require.Equal(t, entry, gotEntry)
				require.Equal(t, payload, gotPayload)
			case "orphan-payload":
				require.ErrorIs(t, err, ledger.ErrCorrupt)
				require.False(t, found)
				_, err = store.GetBounded(ledger.NoSQLJournalTable(), probe.key, 40)
				require.True(t, database.IsErrNotFound(err), "a read must not repair the orphan")
			}
			after, err := instance.mtc.runtime.Journal.State()
			require.NoError(t, err)
			if scenario == "concurrent-append" {
				require.Equal(t, before.Size+1, after.Size)
			} else {
				require.Equal(t, before, after)
			}
		})
	}
}
