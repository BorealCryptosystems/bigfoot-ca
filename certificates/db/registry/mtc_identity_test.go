// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestMTCParticipantIdentityRelationships(t *testing.T) {
	newKey := func() identity.PublicKey {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		spki, err := x509.MarshalPKIXPublicKey(key.Public())
		require.NoError(t, err)
		parsed, err := identity.ParseSPKI(spki)
		require.NoError(t, err)
		return parsed
	}
	base := MTCIdentity{
		Domain:    uuid.New(),
		Authority: uuid.New(),
		CAID:      []byte{1},
		MirrorID:  []byte{2},
		LogNumber: 1,
		CA:        newKey(),
		Mirror:    newKey(),
	}
	var err error
	base.Origin, err = certificate.LogOrigin(base.CAID, base.LogNumber)
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		change func(*MTCIdentity)
		valid  bool
	}{
		{name: "same CA and mirror, different log", change: func(*MTCIdentity) {}, valid: true},
		{name: "new CA and mirror identities", change: func(id *MTCIdentity) {
			id.CAID = []byte{3}
			id.MirrorID = []byte{4}
			id.CA = newKey()
			id.Mirror = newKey()
		}, valid: true},
		{name: "new mirror identity only", change: func(id *MTCIdentity) {
			id.MirrorID = []byte{4}
			id.Mirror = newKey()
		}, valid: true},
		{name: "CA key changed under old CA ID", change: func(id *MTCIdentity) { id.CA = newKey() }},
		{name: "mirror key changed under old mirror ID", change: func(id *MTCIdentity) { id.Mirror = newKey() }},
		{name: "CA ID reused as mirror ID", change: func(id *MTCIdentity) { id.MirrorID = base.CAID }},
		{name: "mirror ID reused as CA ID", change: func(id *MTCIdentity) { id.CAID = base.MirrorID }},
		{name: "same origin in different domains", change: func(id *MTCIdentity) { id.LogNumber = base.LogNumber }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := base
			other.Domain = uuid.New()
			other.LogNumber = 2
			tc.change(&other)
			other.Origin, err = certificate.LogOrigin(other.CAID, other.LogNumber)
			require.NoError(t, err)
			require.Equal(t, tc.valid, distinctMTCIdentities(base, other))
			require.Equal(t, tc.valid, distinctMTCIdentities(other, base))
		})
	}
}
