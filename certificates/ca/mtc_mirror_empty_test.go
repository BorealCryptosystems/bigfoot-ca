// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

func TestMTCMirrorChangeEmptyJournal(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
				cfg.DB.Type = driver
				cfg.MTC.ViewStore.Type = driver
				cfg.MTC.Lifecycle = nil
				cfg.MTC.TransportTimeout = &provisioner.Duration{Duration: 300 * time.Second}
				cfg.CRL = &config.CRLConfig{
					Enabled: true, CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute},
				}
			}, func(t *testing.T, ca *CA, err error, cfg *config.Config, _ mtcOptions, _ []net.Listener) {
				require.NoError(t, err)
				participant, err := ca.MTCParticipant()
				require.NoError(t, err)
				id, err := participant.MTCIdentity()
				require.NoError(t, err)
				require.NoError(t, ca.Stop())
				before := snapshotMTCJournal(t, cfg)
				next := copyMTCMirrorConfig(cfg)
				key, err := mldsa.GenerateKey(mldsa.MLDSA44())
				require.NoError(t, err)
				next.MTC.MirrorID = []byte{3}
				next.MTC.MirrorPublic = key.Public().(*mldsa.PublicKey).Bytes()
				cancelled, cancel := context.WithCancel(t.Context())
				cancel()
				_, err = ChangeMTCMirror(cancelled, cfg, next, nil)
				require.ErrorIs(t, err, context.Canceled)
				_, err = ChangeMTCMirror(t.Context(), cfg, next, []byte("not an empty checkpoint"))
				require.Error(t, err)
				result, err := ChangeMTCMirror(t.Context(), cfg, next, nil)
				require.NoError(t, err)
				require.Equal(t, id.Domain, result.Journal.Domain)
				require.Equal(t, id.Origin, result.Journal.Origin)
				require.Zero(t, result.Head.Size)
				require.Equal(t, before, snapshotMTCJournal(t, next))
				store, err := openRoleStore(next.DB, false)
				require.NoError(t, err)
				require.NoError(t, ensureAuthorityRole(store, next, &options{}))
				require.Error(t, ensureAuthorityRole(store, cfg, &options{}))
				require.NoError(t, store.Shutdown())
				invalid := copyMTCMirrorConfig(next)
				invalid.MTC.MirrorID = cfg.MTC.MirrorID
				_, err = ChangeMTCMirror(t.Context(), next, invalid, nil)
				require.ErrorContains(t, err, "already bound to another key")
				require.Equal(t, before, snapshotMTCJournal(t, next))
			})
		})
	}
}
