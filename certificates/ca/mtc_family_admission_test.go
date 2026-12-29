// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/stretchr/testify/require"
)

// Exercise the public binding against actual family and peer registries.
// No CA server is started by this component-level test.
func mtcFamilyGuard(t *testing.T, x *mtcFamilyRuntimeFixture, peer mtcPeerRegistry) (*CA, *registry.Guard) {
	t.Helper()
	ca := &CA{mtc: &mtcServices{
		family: x.selector, participant: x.selector.participant,
	}}
	participant, err := ca.MTCParticipant()
	require.NoError(t, err)
	guard, err := registry.NewGuardWithMTC([]*registry.Store{peer.store},
		[]registry.MTCParticipant{participant}, 300*time.Second, 16)
	require.NoError(t, err)
	return ca, guard
}

func TestMTCFamilyKeyAdmission(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			peer := newMTCPeerRegistry(t)
			template, spki := mtcAppendSubject(t)
			grant := completedMTCSubjectPeer(t, peer, template, spki)
			ca, guard := mtcFamilyGuard(t, x, peer)
			// Select before binding to prove an already returned engine also
			// observes the one shared admission configuration.
			first, opts, err := x.selector.current(t.Context())
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			require.ErrorIs(t, ca.BindMTCAppendGuard(ctx, guard), context.Canceled)
			require.NoError(t, ca.BindMTCAppendGuard(t.Context(), guard))
			require.ErrorIs(t, ca.BindMTCAppendGuard(t.Context(), guard), issuer.ErrInvalid)
			id, err := x.selector.participant.MTCIdentity()
			require.NoError(t, err)
			for _, key := range []identity.PublicKey{id.CA, id.Mirror} {
				_, err := first.Issuer.SubmitContext(t.Context(), sha256.Sum256(key.RawDER()), template, key.RawDER())
				require.ErrorIs(t, err, registry.ErrConflict)
			}
			state, err := first.Journal.State()
			require.NoError(t, err)
			require.Zero(t, state.Size)
			request := sha256.Sum256(spki)
			_, err = first.Issuer.SubmitContext(t.Context(), request, template, spki)
			require.NoError(t, err)
			advanced, err := first.Worker.Step(t.Context())
			require.NoError(t, err)
			require.True(t, advanced)
			der, err := first.Issuer.Complete(t.Context(), request, time.Now())
			require.NoError(t, err)
			_, err = x.selector.family.Rotate(t.Context(), 1, x.views,
				opts.Runtime.Trust.CAPublic, opts.Runtime.Trust.MirrorID, opts.Runtime.Trust.MirrorPublic)
			require.NoError(t, err)
			origin := first.Issuer.Origin()
			require.NoError(t, first.Close())
			_, err = guard.Revoke(t.Context(), peer.store, grant)
			require.NoError(t, err)
			second, _, err := x.selector.current(t.Context())
			require.NoError(t, err)
			_, err = second.Issuer.SubmitContext(t.Context(), [32]byte{2}, template, spki)
			require.ErrorIs(t, err, registry.ErrConflict)
			state, err = second.Journal.State()
			require.NoError(t, err)
			require.Zero(t, state.Size, "rotation must not lose the key block")
			allowed, allowedSPKI := mtcAppendSubject(t)
			_, err = second.Issuer.SubmitContext(t.Context(), [32]byte{3}, allowed, allowedSPKI)
			require.NoError(t, err, "an independent subject remains admissible")
			require.NoError(t, second.Close())
			x.stopGuard()
			x.stopMirror()
			old, _, err := x.selector.forOrigin(t.Context(), origin)
			require.NoError(t, err)
			got, err := old.Issuer.Complete(t.Context(), request, time.Now())
			require.NoError(t, err)
			require.Equal(t, der, got, "a durable result remains readable after key blocking")
			require.NoError(t, old.Close())
		})
	}
}

func TestMTCFamilyFirstCompletionAdmission(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			peer := newMTCPeerRegistry(t)
			template, spki := mtcAppendSubject(t)
			grant := completedMTCSubjectPeer(t, peer, template, spki)
			ca, guard := mtcFamilyGuard(t, x, peer)
			require.NoError(t, ca.BindMTCAppendGuard(t.Context(), guard))
			first, opts, err := x.selector.current(t.Context())
			require.NoError(t, err)
			request := sha256.Sum256(spki)
			_, err = first.Issuer.SubmitContext(t.Context(), request, template, spki)
			require.NoError(t, err)
			_, err = first.Worker.Step(t.Context())
			require.NoError(t, err)
			_, err = x.selector.family.Rotate(t.Context(), 1, x.views,
				opts.Runtime.Trust.CAPublic, opts.Runtime.Trust.MirrorID, opts.Runtime.Trust.MirrorPublic)
			require.NoError(t, err)
			origin := first.Issuer.Origin()
			require.NoError(t, first.Close())
			_, err = guard.Revoke(t.Context(), peer.store, grant)
			require.NoError(t, err)
			old, _, err := x.selector.forOrigin(t.Context(), origin)
			require.NoError(t, err)
			before, err := old.Journal.State()
			require.NoError(t, err)
			der, err := old.Issuer.Complete(t.Context(), request, time.Now())
			require.ErrorIs(t, err, registry.ErrConflict)
			require.Empty(t, der)
			stored, found, err := old.Issuer.StoredACMECertificate(request)
			require.NoError(t, err)
			require.False(t, found)
			require.Empty(t, stored)
			after, err := old.Journal.State()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.NoError(t, old.Close())
		})
	}
}

func TestMTCFamilyLateAdmission(t *testing.T) {
	x := newMTCFamilyRuntimeFixture(t, "bbolt")
	require.ErrorIs(t, x.selector.admission.bind(nil, nil), issuer.ErrInvalid)
	ca, guard := mtcFamilyGuard(t, x, newMTCPeerRegistry(t))
	first, _, err := x.selector.current(t.Context())
	require.NoError(t, err)
	template, spki := mtcAppendSubject(t)
	_, err = first.Issuer.SubmitContext(t.Context(), sha256.Sum256(spki), template, spki)
	require.NoError(t, err)
	require.NoError(t, first.Close())
	second, _, err := x.selector.current(t.Context())
	require.NoError(t, err)
	require.ErrorIs(t, ca.BindMTCAppendGuard(t.Context(), guard), issuer.ErrInvalid)
	require.NoError(t, second.Close())
}

func TestMTCFamilyConcurrentAdmissionBinding(t *testing.T) {
	x := newMTCFamilyRuntimeFixture(t, "bbolt")
	peer := newMTCPeerRegistry(t)
	template, spki := mtcAppendSubject(t)
	grant := completedMTCSubjectPeer(t, peer, template, spki)
	ca, guard := mtcFamilyGuard(t, x, peer)
	_, err := guard.Revoke(t.Context(), peer.store, grant)
	require.NoError(t, err)
	selected, _, err := x.selector.current(t.Context())
	require.NoError(t, err)
	type outcome struct {
		binding bool
		err     error
	}
	start := make(chan struct{})
	results := make(chan outcome, 2)
	go func() {
		<-start
		results <- outcome{binding: true, err: ca.BindMTCAppendGuard(t.Context(), guard)}
	}()
	go func() {
		<-start
		_, err := selected.Issuer.SubmitContext(t.Context(), sha256.Sum256(spki), template, spki)
		results <- outcome{err: err}
	}()
	close(start)
	var bound, appended error
	for range 2 {
		result := <-results
		if result.binding {
			bound = result.err
		} else {
			appended = result.err
		}
	}
	state, err := selected.Journal.State()
	require.NoError(t, err)
	if bound == nil {
		require.ErrorIs(t, appended, registry.ErrConflict)
		require.Zero(t, state.Size, "successful binding must protect the concurrent append")
	} else {
		require.ErrorIs(t, bound, issuer.ErrInvalid)
		require.NoError(t, appended)
		require.EqualValues(t, 1, state.Size, "unbound append must make later binding impossible")
	}
	require.ErrorIs(t, ca.BindMTCAppendGuard(t.Context(), guard), issuer.ErrInvalid)
	require.NoError(t, selected.Close())
}
