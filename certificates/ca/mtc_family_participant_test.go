// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyStoreParticipant(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg := mtcFamilyInitConfig(t, driver)
			store := openFamilyInitStore(t, cfg.DB)
			require.NoError(t, ensureAuthorityRole(store, cfg, &options{initializeLocalStore: true}))
			family, err := openConfiguredMTCFamily(t.Context(), store, cfg.MTC)
			require.NoError(t, err)
			binding, _, err := family.Current(t.Context())
			require.NoError(t, err)
			journal, err := family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			caKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.CAPublic)
			require.NoError(t, err)
			mirrorKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.MTC.MirrorPublic)
			require.NoError(t, err)
			runtime := &mtcruntime.Runtime{Journal: journal}
			opt := mtcOptions{Runtime: mtcruntime.Options{Trust: certificate.Trust{
				CAID: cfg.MTC.CAID, MirrorID: cfg.MTC.MirrorID, LogNumber: 1,
				CAPublic: caKey, MirrorPublic: mirrorKey,
			}}}
			participant, err := newMTCStoreParticipant(store, cfg, runtime, opt)
			require.NoError(t, err)
			id, err := participant.MTCIdentity()
			require.NoError(t, err)
			require.Equal(t, binding.Domain, id.Domain)
			require.Equal(t, binding.Hash, id.FamilyHash)
			require.Equal(t, uint16(1), id.LogNumber)
			require.Equal(t, uint16(3), id.LastLogNumber)
			peer := newMTCPeerRegistry(t)
			guard, err := registry.NewGuardWithMTC([]*registry.Store{peer.store}, []registry.MTCParticipant{participant}, 300*time.Second, 16)
			require.NoError(t, err)
			require.NoError(t, guard.CheckMTCJournal(t.Context(), id.Domain))
			id.CAID[0] ^= 1
			again, err := participant.MTCIdentity()
			require.NoError(t, err)
			require.Equal(t, cfg.MTC.CAID, again.CAID, "caller mutated the captured identity")
			changed := opt
			changed.Runtime.Trust.LogNumber = 2
			_, err = newMTCStoreParticipant(store, cfg, runtime, changed)
			require.Error(t, err, "future engine selected from first journal")
			otherCfg := mtcFamilyInitConfig(t, driver)
			other := openFamilyInitStore(t, otherCfg.DB)
			_, err = journal.FamilyBinding(t.Context(), other)
			require.Error(t, err)
			role, err := store.Get(authorityRoleTable, authorityRoleKey)
			require.NoError(t, err)
			require.NoError(t, store.Set(authorityRoleTable, authorityRoleKey, []byte("changed")))
			_, err = participant.MTCIdentity()
			require.Error(t, err)
			require.NoError(t, store.Set(authorityRoleTable, authorityRoleKey, role))
			require.NoError(t, guard.CheckMTCJournal(t.Context(), again.Domain))
			require.NoError(t, store.Set([]byte("mtc_family_catalog"), []byte("catalog"), []byte("changed")))
			_, err = participant.MTCIdentity()
			require.Error(t, err)
			require.Error(t, guard.CheckMTCJournal(t.Context(), again.Domain))
		})
	}
}
