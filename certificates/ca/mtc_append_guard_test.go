// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func mtcAppendSubject(t *testing.T) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	return &x509.Certificate{
		Subject:   pkix.Name{CommonName: "append.example.test"},
		DNSNames:  []string{"append.example.test"},
		KeyUsage:  x509.KeyUsageDigitalSignature,
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(time.Minute),
	}, spki
}

func TestMTCLocalAppendBinding(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			withRealMTCParticipantDriver(t, driver, func(t *testing.T, ca *CA, participant registry.MTCParticipant, id registry.MTCIdentity) {
				peer := newMTCPeerRegistry(t)
				guard, err := registry.NewGuardWithMTC([]*registry.Store{peer.store}, []registry.MTCParticipant{participant}, 300*time.Second, 16)
				require.NoError(t, err)
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				require.ErrorIs(t, ca.BindMTCAppendGuard(ctx, guard), context.Canceled)
				require.NoError(t, ca.BindMTCAppendGuard(t.Context(), guard))
				require.ErrorIs(t, ca.BindMTCAppendGuard(t.Context(), guard), issuer.ErrInvalid)
				require.ErrorIs(t, guard.CheckMTCJournal(t.Context(), uuid.New()), registry.ErrMissing)
				template, spki := mtcAppendSubject(t)
				request := sha256.Sum256([]byte("authorized local append"))
				engine := ca.mtc.runtime.Issuer
				index, err := engine.SubmitContext(t.Context(), request, template, spki)
				require.NoError(t, err)
				require.Zero(t, index)
				before, err := ca.mtc.runtime.Journal.State()
				require.NoError(t, err)
				require.EqualValues(t, 1, before.Size)
				index, err = engine.SubmitContext(t.Context(), request, template, spki)
				require.NoError(t, err)
				require.Zero(t, index, "existing content must keep its index")
				changed := *template
				changed.DNSNames = []string{"foreign.example.test"}
				_, err = engine.SubmitContext(t.Context(), request, &changed, spki)
				require.ErrorIs(t, err, ledger.ErrConflict)
				for _, key := range []identity.PublicKey{id.CA, id.Mirror} {
					_, err = engine.SubmitContext(t.Context(), sha256.Sum256(key.RawDER()), template, key.RawDER())
					require.ErrorIs(t, err, registry.ErrConflict)
				}
				_, err = engine.SubmitContext(ctx, sha256.Sum256([]byte("canceled append")), template, spki)
				require.ErrorIs(t, err, context.Canceled)
				after, err := ca.mtc.runtime.Journal.State()
				require.NoError(t, err)
				require.Equal(t, before, after)
				require.NoError(t, ca.Stop())
				require.Error(t, guard.CheckMTCJournal(t.Context(), id.Domain))
				require.Error(t, ca.BindMTCAppendGuard(t.Context(), guard))
			})
		})
	}
}

func TestMTCLocalAppendLateBinding(t *testing.T) {
	withRealMTCParticipant(t, func(t *testing.T, ca *CA, participant registry.MTCParticipant, _ registry.MTCIdentity) {
		peer := newMTCPeerRegistry(t)
		guard, err := registry.NewGuardWithMTC([]*registry.Store{peer.store}, []registry.MTCParticipant{participant}, 300*time.Second, 16)
		require.NoError(t, err)
		template, spki := mtcAppendSubject(t)
		_, err = ca.mtc.runtime.Issuer.SubmitContext(t.Context(), sha256.Sum256(spki), template, spki)
		require.NoError(t, err)
		require.ErrorIs(t, ca.BindMTCAppendGuard(t.Context(), guard), issuer.ErrInvalid)
	})
}
