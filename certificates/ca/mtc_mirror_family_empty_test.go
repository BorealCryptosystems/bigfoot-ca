// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyEmptyMirrorChange(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			cfg := mtcCATestConfig(t, t.TempDir())
			cfg.MTC, cfg.DB, cfg.AuthorityConfig = x.cfg.MTC, x.cfg.DB, x.cfg.AuthorityConfig
			cfg.MTC.Public, cfg.MTC.LDP = nil, nil
			require.NoError(t, cfg.Validate())
			journal, err := x.selector.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			identity, err := journal.Identity()
			require.NoError(t, err)
			head, err := journal.State()
			require.NoError(t, err)
			require.Zero(t, head.Size)
			x.stopGuard()
			x.stopMirror()
			require.NoError(t, x.viewOwner.Shutdown())
			require.NoError(t, x.owner.Shutdown())
			next := copyMTCMirrorConfig(cfg)
			key, err := mldsa.GenerateKey(mldsa.MLDSA44())
			require.NoError(t, err)
			next.MTC.MirrorID = []byte{9}
			next.MTC.MirrorPublic = key.Public().(*mldsa.PublicKey).Bytes()
			_, err = ChangeMTCMirror(t.Context(), cfg, next, []byte("nonempty note"))
			require.Error(t, err)
			result, err := ChangeMTCMirror(t.Context(), cfg, next, nil)
			require.NoError(t, err)
			require.Equal(t, identity, result.Journal)
			require.Equal(t, head, result.Head)
			owner, err := openRoleStore(next.DB, false)
			require.NoError(t, err)
			defer func() { require.NoError(t, owner.Shutdown()) }()
			require.NoError(t, ensureAuthorityRole(owner, next, &options{}))
			require.Error(t, ensureAuthorityRole(owner, cfg, &options{}))
			family, err := openConfiguredMTCFamily(t.Context(), owner, next.MTC)
			require.NoError(t, err)
			journal, err = family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			observed, note, found, err := journal.PublishedCheckpoint()
			require.NoError(t, err)
			require.False(t, found)
			require.Nil(t, note)
			require.Equal(t, head, observed)
			record, token, err := journal.LocalPublicRecord(t.Context())
			require.NoError(t, err)
			require.Zero(t, record.CheckedSize)
			require.Nil(t, token, "empty change invents no public promotion")
		})
	}
}
