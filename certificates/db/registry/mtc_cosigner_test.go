// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/stretchr/testify/require"
)

func cosignerTestKey(t *testing.T) identity.PublicKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	public, err := identity.ParseSPKI(der)
	require.NoError(t, err)
	return public
}

func TestMTCCosignerIdentityPersistence(t *testing.T) {
	engines(t, func(t *testing.T, engine Engine) {
		fixture := initFixture(t, engine)
		store := fixture.open(t)
		caID, mirrorID, nextID := []byte{1}, []byte{2}, []byte{3}
		ca, mirror, next := cosignerTestKey(t), cosignerTestKey(t), cosignerTestKey(t)
		bind := func(id []byte, key identity.PublicKey, role string) error {
			return store.runPublication(func(tx transaction) error {
				return store.bindMTCCosigner(tx, id, key, role, true)
			})
		}
		require.NoError(t, bind(caID, ca, "mtc-ca"))
		require.NoError(t, bind(mirrorID, mirror, "mtc-mirror"))
		require.NoError(t, store.run(false, func(tx transaction) error {
			if err := store.bindMTCCosigner(tx, nextID, next, "mtc-mirror", false); err != nil {
				return err
			}
			return requireAbsent(tx, store.config.index("mtc-cosigner", nextID))
		}))
		require.NoError(t, store.Close())
		store = fixture.open(t)
		require.NoError(t, bind(caID, ca, "mtc-ca"))
		require.NoError(t, bind(mirrorID, mirror, "mtc-mirror"))
		require.ErrorIs(t, bind(caID, next, "mtc-ca"), ErrConflict)
		require.ErrorIs(t, bind(mirrorID, next, "mtc-mirror"), ErrConflict)
		require.ErrorIs(t, bind(mirrorID, mirror, "mtc-ca"), ErrConflict)
		require.NoError(t, bind(nextID, next, "mtc-mirror"))
		require.NoError(t, store.Close())
		store = fixture.open(t)
		require.ErrorIs(t, bind(mirrorID, next, "mtc-mirror"), ErrConflict, "old IDs remain bound after replacement")
		require.NoError(t, bind(mirrorID, mirror, "mtc-mirror"))
		require.NoError(t, bind(nextID, next, "mtc-mirror"))
	})
}

func TestMTCCosignerBindingRefusals(t *testing.T) {
	fixture := initFixture(t, Bolt)
	store := fixture.open(t)
	key := cosignerTestKey(t)
	for _, tc := range []struct {
		name string
		id   []byte
		key  identity.PublicKey
		role string
	}{
		{name: "empty ID", key: key, role: "mtc-ca"},
		{name: "malformed ID", id: []byte{0x80}, key: key, role: "mtc-ca"},
		{name: "empty key", id: []byte{1}, role: "mtc-ca"},
		{name: "unknown role", id: []byte{1}, key: key, role: "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := store.runPublication(func(tx transaction) error {
				return store.bindMTCCosigner(tx, tc.id, tc.key, tc.role, true)
			})
			require.ErrorIs(t, err, ErrInvalid)
			require.NoError(t, store.run(false, func(tx transaction) error {
				return requireAbsent(tx, store.config.index("mtc-cosigner", tc.id))
			}))
		})
	}
}
