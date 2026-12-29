// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestMTCFamilyCheckpointAutomaticRotation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixtureCapacity(t, driver, 2)
			s := &mtcFamilyCheckpoint{family: x.selector}
			t.Cleanup(func() { require.NoError(t, s.Close()) })
			ctx := t.Context()
			template, spki := mtcAppendSubject(t)
			template.NotAfter = time.Now().Add(time.Hour).UTC().Truncate(time.Second)
			var firstDER []byte
			for number := uint16(1); number <= 3; number++ {
				selected, options, err := x.selector.current(ctx)
				require.NoError(t, err)
				require.Equal(t, number, options.Runtime.Trust.LogNumber)
				for index := byte(0); index < 2; index++ {
					_, err = selected.Issuer.SubmitContext(ctx, [32]byte{byte(number), index}, template, spki)
					require.NoError(t, err)
				}
				// One-entry batches leave the final checkpoint incomplete.
				advanced, err := s.Step(ctx)
				require.NoError(t, err)
				require.True(t, advanced)
				_, current, err := x.selector.family.Current(ctx)
				require.NoError(t, err)
				require.Equal(t, number, current)
				kept := s.selected
				require.NotNil(t, kept)
				advanced, err = s.Step(ctx)
				require.NoError(t, err)
				require.True(t, advanced)
				_, current, err = x.selector.family.Current(ctx)
				require.NoError(t, err)
				if number < 3 {
					require.Equal(t, number+1, current)
					require.Nil(t, s.selected, "rotation must release the previous worker")
					closed, err := x.selector.family.Closed(ctx, number, options.Runtime.Trust.CAPublic)
					require.NoError(t, err)
					require.Equal(t, uint64(2), closed.State.Size)
					latest, landmarks, err := selected.Journal.ActiveLandmarks(time.Now(), 3)
					require.NoError(t, err)
					require.Zero(t, latest, "rotation must not wait for the final landmark")
					require.Equal(t, []ledger.Landmark{{}}, landmarks, "only landmark zero exists")
				} else {
					require.Equal(t, number, current)
					require.Same(t, kept, s.selected, "idle worker must be reused")
				}
				// Completion can still use its original engine after rotation.
				der, err := selected.Issuer.Complete(ctx, [32]byte{byte(number), 0}, time.Now())
				require.NoError(t, err)
				trust := options.Runtime.Trust
				trust.Now, trust.Purpose = time.Now(), x509.ExtKeyUsageAny
				cert, err := certificate.VerifyStandalone(der, trust)
				require.NoError(t, err)
				require.Equal(t, uint64(number)<<48, cert.SerialNumber.Uint64())
				if number == 1 {
					firstDER = der
				}
				_, err = selected.Issuer.SubmitContext(ctx, [32]byte{byte(number), 9}, template, spki)
				require.Error(t, err, "full or closed journal must refuse append")
				require.NoError(t, selected.Close())
			}
			advanced, err := s.Step(ctx)
			require.NoError(t, err, "range exhaustion is not a service failure")
			require.False(t, advanced)
			manager, err := landmark.NewFamily(x.selector.family, ledger.FamilyLandmarkOptions{
				Cadence:        time.Second,
				MaxLifetime:    time.Hour,
				MaxScanEntries: 2,
				MaxActive:      3,
			})
			require.NoError(t, err)
			now := time.Now().UTC().Truncate(time.Second)
			for n := 0; n < 3; n++ {
				allocated, err := manager.Step(now.Add(time.Duration(n) * time.Second))
				require.NoError(t, err)
				require.True(t, allocated, "landmarks remain active after range exhaustion")
			}
			x.stopMirror()
			_, err = s.Step(ctx)
			require.True(t, worker.IsIdleMirrorUnavailable(err), "%v", err)
			assertMTCFamilyIdleSupervision(t, s, x)
			x.stopGuard()
			require.NoError(t, s.Close())
			x.reopen(t)
			historical, _, err := x.selector.forNumber(ctx, 1)
			require.NoError(t, err)
			der, err := historical.Issuer.Complete(ctx, [32]byte{1, 0}, time.Now())
			require.NoError(t, err)
			require.Equal(t, firstDER, der)
			require.NoError(t, historical.Close())
		})
	}
}

func assertMTCFamilyIdleSupervision(t *testing.T, s *mtcFamilyCheckpoint, x *mtcFamilyRuntimeFixture) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	before := x.guardCalls.Load()
	finished := make(chan error, 1)
	go func() { finished <- s.Run(ctx, 10*time.Millisecond, 0) }()
	deadline := time.NewTimer(300 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-finished:
			t.Fatalf("idle mirror read stopped supervision: %v", err)
		case <-deadline.C:
			t.Fatal("idle supervision deadline expired")
		case <-tick.C:
			if x.guardCalls.Load() >= before+3 {
				cancel()
				select {
				case err := <-finished:
					require.ErrorIs(t, err, context.Canceled)
				case <-deadline.C:
					t.Fatal("idle supervisor did not stop")
				}
				return
			}
		}
	}
}

// Fail a real authority transaction before or after its commit. All other
// storage operations retain the actual driver and its transaction behavior.
type mtcFamilyCheckpointCommitFault struct {
	*authoritydb.DB
	after bool
	calls int
}

func (f *mtcFamilyCheckpointCommitFault) UpdateContext(ctx context.Context, tx *database.Tx) error {
	f.calls++
	if f.after {
		if err := f.DB.UpdateContext(ctx, tx); err != nil {
			return err
		}
	}
	return errors.New("injected loss of rotation commit response")
}

func TestMTCFamilyCheckpointUncertainRotation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		for _, after := range []bool{false, true} {
			t.Run(driver+map[bool]string{false: "/before", true: "/after"}[after], func(t *testing.T) {
				x := newMTCFamilyRuntimeFixture(t, driver)
				s := &mtcFamilyCheckpoint{family: x.selector}
				t.Cleanup(func() { require.NoError(t, s.Close()) })
				_, err := s.Step(t.Context())
				require.NoError(t, err)
				template, spki := mtcAppendSubject(t)
				_, err = s.selected.Issuer.SubmitContext(t.Context(), [32]byte{1}, template, spki)
				require.NoError(t, err)
				_, err = s.selected.Worker.Step(t.Context())
				require.NoError(t, err)
				probe := &mtcFamilyCheckpointCommitFault{
					DB:    x.owner,
					after: after,
				}
				x.selector.family, err = ledger.OpenLocalNoSQLFamily(t.Context(), probe, x.selector.config)
				require.NoError(t, err)
				first := s.Run(t.Context(), time.Millisecond, 10)
				require.ErrorIs(t, first, ledger.ErrUncertain)
				require.Equal(t, 1, probe.calls)
				_, err = s.Step(t.Context())
				require.ErrorIs(t, err, first)
				require.ErrorIs(t, s.Run(t.Context(), time.Millisecond, 10), first)
				require.Equal(t, 1, probe.calls, "a rotation transaction must never be repeated")
				require.NoError(t, s.Close())
				x.reopen(t)
				_, number, err := x.selector.family.Current(t.Context())
				require.NoError(t, err)
				require.Equal(t, map[bool]uint16{false: 1, true: 2}[after], number)
			})
		}
	}
}

func TestMTCFamilyCheckpointPublishedRotationOffline(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			selected, _, err := x.selector.current(t.Context())
			require.NoError(t, err)
			template, spki := mtcAppendSubject(t)
			_, err = selected.Issuer.SubmitContext(t.Context(), [32]byte{1}, template, spki)
			require.NoError(t, err)
			_, err = selected.Worker.Step(t.Context())
			require.NoError(t, err)
			require.NoError(t, selected.Close())
			x.stopMirror()
			x.stopGuard()
			guardCalls, mirrorCalls := x.guardCalls.Load(), x.mirrorCalls.Load()
			s := &mtcFamilyCheckpoint{family: x.selector}
			advanced, err := s.Step(t.Context())
			require.NoError(t, err)
			require.True(t, advanced)
			require.NoError(t, s.Close())
			require.Equal(t, guardCalls, x.guardCalls.Load())
			require.Equal(t, mirrorCalls, x.mirrorCalls.Load())
			_, current, err := x.selector.family.Current(t.Context())
			require.NoError(t, err)
			require.Equal(t, uint16(2), current)
		})
	}
}

func TestMTCFamilyCheckpointRotationFailure(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newMTCFamilyRuntimeFixture(t, driver)
			selected, _, err := x.selector.current(t.Context())
			require.NoError(t, err)
			template, spki := mtcAppendSubject(t)
			_, err = selected.Issuer.SubmitContext(t.Context(), [32]byte{1}, template, spki)
			require.NoError(t, err)
			_, err = selected.Worker.Step(t.Context())
			require.NoError(t, err)
			require.NoError(t, selected.Close())
			key := append([]byte{1, 0, 1}, []byte("published-checkpoint")...)
			note, err := x.owner.Get(ledger.NoSQLJournalTable(), key)
			require.NoError(t, err)
			changed := bytes.Clone(note)
			changed[len(changed)-3] ^= 1
			require.NoError(t, x.owner.Set(ledger.NoSQLJournalTable(), key, changed))
			s := &mtcFamilyCheckpoint{family: x.selector}
			advanced, first := s.Step(t.Context())
			require.Error(t, first)
			require.False(t, advanced)
			require.NotNil(t, s.terminal)
			// Repairing a fixture does not authorize a retry in this supervisor.
			require.NoError(t, x.owner.Set(ledger.NoSQLJournalTable(), key, note))
			_, err = s.Step(t.Context())
			require.ErrorIs(t, err, first)
			require.ErrorIs(t, s.Run(t.Context(), time.Millisecond, 10), first)
			_, current, err := x.selector.family.Current(t.Context())
			require.NoError(t, err)
			require.Equal(t, uint16(1), current)
			require.NoError(t, s.Close())
		})
	}
}

func TestMTCFamilyCheckpointRun(t *testing.T) {
	x := newMTCFamilyRuntimeFixture(t, "bbolt")
	s := &mtcFamilyCheckpoint{family: x.selector}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := s.Step(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, x.guardCalls.Load())
	require.Zero(t, x.mirrorCalls.Load())
	_, err = s.Step(nil)
	require.Error(t, err)
	require.Error(t, s.Run(t.Context(), 0, 0))
	require.Error(t, s.Run(t.Context(), time.Second, -1))
	selected, _, err := x.selector.current(t.Context())
	require.NoError(t, err)
	template, spki := mtcAppendSubject(t)
	_, err = selected.Issuer.SubmitContext(t.Context(), [32]byte{1}, template, spki)
	require.NoError(t, err)
	require.NoError(t, selected.Close())
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- s.Run(ctx, 10*time.Millisecond, 0) }()
	// This is a supervision ceiling, not a service latency requirement.
	deadline := time.NewTimer(300 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-finished:
			t.Fatalf("supervisor stopped before rotation: %v", err)
		case <-deadline.C:
			t.Fatal("rotation supervision expired")
		case <-tick.C:
			_, current, err := x.selector.family.Current(t.Context())
			require.NoError(t, err)
			if current == 2 {
				require.Error(t, s.Run(ctx, time.Second, 0))
				_, err = s.Step(ctx)
				require.Error(t, err)
				require.Error(t, s.Close(), "running service still owns its worker")
				cancel()
				select {
				case err := <-finished:
					require.ErrorIs(t, err, context.Canceled)
				case <-deadline.C:
					t.Fatal("supervisor did not stop after cancellation")
				}
				require.NoError(t, s.Close())
				_, err = s.Step(t.Context())
				require.Error(t, err)
				_, _, err = x.selector.family.Current(t.Context())
				require.NoError(t, err, "closing borrowed wrappers must preserve the owner")
				return
			}
		}
	}
}
