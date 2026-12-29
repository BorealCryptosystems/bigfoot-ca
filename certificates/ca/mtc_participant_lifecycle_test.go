// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestMTCParticipantIdentityAndClosure(t *testing.T) {
	withRealMTCParticipant(t, func(t *testing.T, ca *CA, participant MTCParticipant, id MTCIdentity) {
		original, err := participant.MTCIdentity()
		require.NoError(t, err)
		id.CAID[0] ^= 1
		id.MirrorID[0] ^= 1
		again, err := participant.MTCIdentity()
		require.NoError(t, err)
		require.Equal(t, original, again, "public observations must own their byte slices")
		store, ok := ca.auth.GetDatabase().(*authoritydb.DB)
		require.True(t, ok)
		raw, err := store.GetBounded(authorityRoleTable, authorityRoleKey, 4096)
		require.NoError(t, err)
		var changed authorityRoleRecord
		require.NoError(t, json.Unmarshal(raw, &changed))
		changed.AuthorityID = uuid.NewString()
		wire, err := json.Marshal(changed)
		require.NoError(t, err)
		require.NoError(t, store.Set(authorityRoleTable, authorityRoleKey, wire))
		_, err = participant.MTCIdentity()
		require.ErrorContains(t, err, "authority role changed")
		_, err = ca.MTCParticipant()
		require.ErrorContains(t, err, "authority role changed", "a new accessor must not bless a changed role")
		require.NoError(t, store.Set(authorityRoleTable, authorityRoleKey, raw))
		require.NoError(t, ca.Stop())
		_, err = participant.MTCIdentity()
		require.ErrorContains(t, err, "authority role is unavailable")
		_, err = ca.MTCParticipant()
		require.Error(t, err)
	})
}
