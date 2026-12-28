// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCIdentityBindingPartialState(t *testing.T) {
	withRealMTCParticipant(t, func(t *testing.T, ca *CA, _ registry.MTCParticipant, identity registry.MTCIdentity) {
		cfg := ca.config
		require.NoError(t, ca.Stop())
		store, err := openRoleStore(cfg.DB, false)
		require.NoError(t, err)
		roleWire, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
		require.NoError(t, err)
		domainKey := []byte("journal-domain-v1")
		domainWire, err := store.GetBounded(ledger.NoSQLJournalTable(), domainKey, 49)
		require.NoError(t, err)
		require.NoError(t, store.Shutdown())
		var role authorityRoleRecord
		require.NoError(t, json.Unmarshal(roleWire, &role))
		role.AuthorityID = ""
		legacyWire, err := json.Marshal(role)
		require.NoError(t, err)
		for _, name := range []string{"role only", "domain only", "unknown field"} {
			t.Run(name, func(t *testing.T) {
				beforeRole, beforeDomain := roleWire, domainWire
				switch name {
				case "role only":
					beforeDomain = nil
				case "domain only":
					beforeRole = legacyWire
				case "unknown field":
					beforeRole = append(append([]byte(nil), legacyWire[:len(legacyWire)-1]...), []byte(",\"unknown\":true}")...)
					beforeDomain = nil
				}
				store, err := openRoleStore(cfg.DB, false)
				require.NoError(t, err)
				require.NoError(t, store.Set(authorityRoleTable, authorityRoleKey, beforeRole))
				if beforeDomain == nil {
					require.NoError(t, store.Del(ledger.NoSQLJournalTable(), domainKey))
				} else {
					require.NoError(t, store.Set(ledger.NoSQLJournalTable(), domainKey, beforeDomain))
				}
				require.NoError(t, store.Shutdown())
				_, err = BindLegacyMTCIdentity(t.Context(), cfg, identity.Authority)
				require.Error(t, err)
				store, err = openRoleStore(cfg.DB, false)
				require.NoError(t, err)
				defer func() { require.NoError(t, store.Shutdown()) }()
				afterRole, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
				require.NoError(t, err)
				require.Equal(t, beforeRole, afterRole)
				afterDomain, err := store.GetBounded(ledger.NoSQLJournalTable(), domainKey, 49)
				if beforeDomain == nil {
					require.True(t, database.IsErrNotFound(err))
				} else {
					require.NoError(t, err)
					require.Equal(t, beforeDomain, afterDomain)
				}
			})
		}
	})
}
