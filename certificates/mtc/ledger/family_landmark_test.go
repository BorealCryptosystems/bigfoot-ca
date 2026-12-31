// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/landmark"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func familyLandmarkOptions() ledger.FamilyLandmarkOptions {
	return ledger.FamilyLandmarkOptions{
		Cadence: 10 * time.Second, MaxLifetime: time.Hour,
		MaxScanEntries: 1, MaxActive: 2,
	}
}

func (x *rotationFixture) appendCertificateEntry(t *testing.T, number uint16, index uint64, expires time.Time) *ledger.NoSQLJournal {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: expires.Add(-24 * time.Hour), NotAfter: expires,
		DNSNames: []string{"landmark.example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, spki, x.config.CAID, number, index, certificate.DefaultLimits())
	require.NoError(t, err)
	actualExpiry, err := certificate.EntryExpiry(entry)
	require.NoError(t, err)
	require.Equal(t, expires.Unix(), actualExpiry)
	j, err := x.family.Journal(t.Context(), number, 65535, 65535)
	require.NoError(t, err)
	got, err := j.AppendAuthorizedIssuance(sha256.Sum256(entry),
		func(position uint64) ([]byte, []byte, error) {
			if position != index {
				return nil, nil, ledger.ErrConflict
			}
			return entry, tbs, nil
		}, func(uint64, []byte) error { return ledger.ErrConflict })
	require.NoError(t, err)
	require.Equal(t, index, got)
	return j
}

func allocateFamilyLandmark(t *testing.T, x *rotationFixture, now time.Time, options ledger.FamilyLandmarkOptions) ledger.FamilyLandmark {
	t.Helper()
	result, err := x.family.AllocateLandmark(t.Context(), now, options, certificate.EntryExpiry)
	require.NoError(t, err)
	return result
}

func TestNoSQLFamilyLandmarkCadenceAndBudget(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			now := time.Unix(1800000000, 0)
			options := familyLandmarkOptions()
			first := x.appendCertificateEntry(t, 1, 0, now.Add(2*time.Hour))
			x.publish(t, 1, first)
			_, err := first.AllocateLandmark(now, options.Cadence, options.MaxLifetime, certificate.EntryExpiry)
			require.ErrorIs(t, err, ledger.ErrFamilyLandmarkRequired)
			require.False(t, first.BindLandmarkManager())
			_, _, err = first.AllocateLandmarkFenced(now, options.Cadence, options.MaxLifetime, 1, certificate.EntryExpiry, nil)
			require.ErrorIs(t, err, ledger.ErrFamilyLandmarkRequired)
			one := allocateFamilyLandmark(t, x, now, options)
			require.Equal(t, uint16(1), one.LogNumber)
			require.Equal(t, now.Add(2*time.Hour).Unix(), one.Landmark.Expires)
			x.rotate(t, 1)
			x.publish(t, 2, x.appendCertificateEntry(t, 2, 0, now.Add(3*time.Hour)))
			_, err = x.family.AllocateLandmark(t.Context(), now.Add(9*time.Second), options, certificate.EntryExpiry)
			require.ErrorIs(t, err, ledger.ErrLandmarkPending)
			x.reopen(t)
			two := allocateFamilyLandmark(t, x, now.Add(10*time.Second), options)
			require.Equal(t, uint16(2), two.LogNumber)
			require.Equal(t, uint64(1), two.Landmark.Number)
			x.rotate(t, 2)
			x.publish(t, 3, x.appendCertificateEntry(t, 3, 0, now.Add(4*time.Hour)))
			_, err = x.family.AllocateLandmark(t.Context(), now.Add(20*time.Second), options, certificate.EntryExpiry)
			require.ErrorIs(t, err, ledger.ErrLimit, "the two older logs already consume the shared budget")
			items, cursor, err := x.family.ActiveLandmarks(t.Context(), now.Add(time.Minute), nil, 1)
			require.NoError(t, err)
			require.Equal(t, []ledger.FamilyLandmark{one}, items)
			items, cursor, err = x.family.ActiveLandmarks(t.Context(), now.Add(time.Minute), cursor, 1)
			require.NoError(t, err)
			require.Equal(t, []ledger.FamilyLandmark{two}, items)
			items, _, err = x.family.ActiveLandmarks(t.Context(), now.Add(time.Minute), cursor, 1)
			require.NoError(t, err)
			require.Empty(t, items)
			three := allocateFamilyLandmark(t, x, now.Add(2*time.Hour), options)
			require.Equal(t, uint16(3), three.LogNumber, "expiry frees budget without deleting historical evidence")
			items, _, err = x.family.ActiveLandmarks(t.Context(), now.Add(2*time.Hour), nil, 8)
			require.NoError(t, err)
			require.Equal(t, []ledger.FamilyLandmark{two, three}, items)
			_, err = x.family.AllocateLandmark(t.Context(), now, options, certificate.EntryExpiry)
			require.ErrorIs(t, err, ledger.ErrLandmarkPending, "a backward clock must not reset cadence")
			old, err := x.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			_, stored, err := old.LandmarkPair(1)
			require.NoError(t, err)
			require.Equal(t, one.Landmark, stored)
		})
	}
}

func TestNoSQLFamilyLandmarkFinalPriority(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			now := time.Unix(1800000000, 0)
			for number := uint16(1); number <= 3; number++ {
				x.publish(t, number, x.appendCertificateEntry(t, number, 0, now.Add(time.Duration(number)*time.Hour)))
				if number < 3 {
					x.rotate(t, number)
				}
			}
			options := familyLandmarkOptions()
			options.MaxActive = 3
			for number := uint16(1); number <= 3; number++ {
				before, priorityErr := x.family.LatestFinalLDP(t.Context(), 2)
				require.NoError(t, priorityErr)
				require.Equal(t, number-1, before)
				result := allocateFamilyLandmark(t, x, now.Add(time.Duration(number-1)*10*time.Second), options)
				after, priorityErr := x.family.LatestFinalLDP(t.Context(), 2)
				require.NoError(t, priorityErr)
				require.Equal(t, min(uint16(2), number), after)
				require.Equal(t, number, result.LogNumber)
				require.Equal(t, uint64(1), result.Landmark.Size)
				require.Equal(t, uint64(1), result.Landmark.Number)
				_, err := x.family.AllocateLandmark(t.Context(), now.Add(time.Duration(number-1)*10*time.Second), options, certificate.EntryExpiry)
				require.ErrorIs(t, err, ledger.ErrLandmarkPending)
			}
			for _, number := range []byte{1, 2} {
				_, err := x.owner.Get([]byte("mtc_family_landmarks"), []byte{'p', 0, number})
				require.True(t, database.IsErrNotFound(err))
				_, err = x.family.Closed(t.Context(), uint16(number), x.ca.Public())
				require.NoError(t, err)
			}
		})
	}
}

func TestNoSQLFamilyLandmarkStaleFinalIndex(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			now := time.Unix(1800000000, 0)
			x.publish(t, 1, x.appendCertificateEntry(t, 1, 0, now.Add(time.Hour)))
			x.rotate(t, 1)
			options := familyLandmarkOptions()
			final := allocateFamilyLandmark(t, x, now, options)
			require.Equal(t, uint16(1), final.LogNumber)

			// Simulate damaged scheduling metadata after the successful atomic
			// allocation, using the real store. It must not hide as idle work.
			key := []byte{'p', 0, 1}
			capacity := make([]byte, 8)
			binary.BigEndian.PutUint64(capacity, x.config.Capacity)
			require.NoError(t, x.owner.Set([]byte("mtc_family_landmarks"), key, capacity))
			_, err := x.family.AllocateLandmark(t.Context(), now.Add(options.Cadence), options, certificate.EntryExpiry)
			require.ErrorIs(t, err, ledger.ErrCorrupt)
			require.NotErrorIs(t, err, ledger.ErrLandmarkPending)
			stored, err := x.owner.Get([]byte("mtc_family_landmarks"), key)
			require.NoError(t, err)
			require.Equal(t, capacity, stored, "diagnosis must not silently repair metadata")
			active, _, err := x.family.ActiveLandmarks(t.Context(), now, nil, 8)
			require.NoError(t, err)
			require.Equal(t, []ledger.FamilyLandmark{final}, active)
		})
	}
}

func TestNoSQLFamilyLandmarkConcurrent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			now := time.Unix(1800000000, 0)
			x.publish(t, 1, x.appendCertificateEntry(t, 1, 0, now.Add(time.Hour)))
			x.rotate(t, 1)
			x.publish(t, 2, x.appendCertificateEntry(t, 2, 0, now.Add(time.Hour)))
			options := familyLandmarkOptions()
			options.MaxActive = 1
			var wg sync.WaitGroup
			results := make(chan error, 6)
			for range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := x.family.AllocateLandmark(t.Context(), now, options, certificate.EntryExpiry)
					results <- err
				}()
			}
			wg.Wait()
			close(results)
			successes := 0
			for err := range results {
				if err == nil {
					successes++
				} else {
					require.True(t, errors.Is(err, ledger.ErrLandmarkPending) || errors.Is(err, ledger.ErrLimit) ||
						errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict), "%v", err)
				}
			}
			require.Equal(t, 1, successes)
			items, _, err := x.family.ActiveLandmarks(t.Context(), now, nil, 8)
			require.NoError(t, err)
			require.Len(t, items, 1)
			require.Equal(t, uint16(1), items[0].LogNumber)
		})
	}
}

func TestNoSQLFamilyLandmarkCommitFailure(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		for _, after := range []bool{false, true} {
			t.Run(driver+map[bool]string{false: "/before", true: "/after"}[after], func(t *testing.T) {
				x := newRotationFixture(t, driver)
				now := time.Unix(1800000000, 0)
				x.publish(t, 1, x.appendCertificateEntry(t, 1, 0, now.Add(time.Hour)))
				x.rotate(t, 1)
				probe := &rotationCommitFault{DB: x.owner, active: true, after: after}
				family, err := ledger.OpenLocalNoSQLFamily(t.Context(), probe, x.config)
				require.NoError(t, err)
				_, err = family.AllocateLandmark(t.Context(), now, familyLandmarkOptions(), certificate.EntryExpiry)
				require.ErrorIs(t, err, ledger.ErrUncertain)
				require.Equal(t, 1, probe.calls)
				j, err := family.Journal(t.Context(), 1, 65535, 65535)
				require.NoError(t, err)
				_, stored, readErr := j.LandmarkPair(1)
				items, _, err := family.ActiveLandmarks(t.Context(), now, nil, 8)
				require.NoError(t, err)
				_, pendingErr := x.owner.Get([]byte("mtc_family_landmarks"), []byte{'p', 0, 1})
				if after {
					require.NoError(t, readErr)
					require.Equal(t, uint64(1), stored.Number)
					require.Len(t, items, 1)
					require.True(t, database.IsErrNotFound(pendingErr))
					_, err = family.AllocateLandmark(t.Context(), now, familyLandmarkOptions(), certificate.EntryExpiry)
					require.ErrorIs(t, err, ledger.ErrLandmarkPending)
				} else {
					require.Error(t, readErr)
					require.Empty(t, items)
					require.NoError(t, pendingErr)
				}
				require.Equal(t, 1, probe.calls)
			})
		}
	}
}

func TestNoSQLFamilyLandmarkBoundsAndIndex(t *testing.T) {
	x := newRotationFixtureCapacity(t, "bbolt", 2)
	now := time.Unix(1800000000, 0)
	x.appendCertificateEntry(t, 1, 0, now.Add(time.Hour))
	j := x.appendCertificateEntry(t, 1, 1, now.Add(3*time.Hour))
	x.publish(t, 1, j)
	options := familyLandmarkOptions()
	_, err := x.family.AllocateLandmark(t.Context(), now, options, certificate.EntryExpiry)
	require.ErrorIs(t, err, ledger.ErrLimit, "expiry scan is bounded before reading entries")
	options.MaxScanEntries = 2
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = x.family.AllocateLandmark(canceled, now, options, certificate.EntryExpiry)
	require.ErrorIs(t, err, context.Canceled)
	malformed := errors.New("malformed entry")
	_, err = x.family.AllocateLandmark(t.Context(), now, options, func([]byte) (int64, error) { return 0, malformed })
	require.ErrorIs(t, err, malformed)
	result := allocateFamilyLandmark(t, x, now, options)
	require.Equal(t, now.Add(3*time.Hour).Unix(), result.Landmark.Expires)
	table := []byte("mtc_family_landmarks")
	expiredKey := make([]byte, 19)
	expiredKey[0] = 'a'
	binary.BigEndian.PutUint64(expiredKey[1:9], 1)
	// The native range excludes old values before their size is inspected.
	require.NoError(t, x.owner.Set(table, expiredKey, make([]byte, 256)))
	items, _, err := x.family.ActiveLandmarks(t.Context(), now, nil, 8)
	require.NoError(t, err)
	require.Equal(t, []ledger.FamilyLandmark{result}, items)
	_, _, err = x.family.ActiveLandmarks(t.Context(), now, []byte("invalid"), 8)
	require.Error(t, err)
	_, _, err = x.family.ActiveLandmarks(t.Context(), now, nil, 129)
	require.Error(t, err)
	_, _, err = x.family.ActiveLandmarks(canceled, now, nil, 8)
	require.ErrorIs(t, err, context.Canceled)
}

func TestNoSQLFamilyLandmarkManager(t *testing.T) {
	x := newRotationFixture(t, "bbolt")
	now := time.Unix(1800000000, 0)
	manager, err := landmark.NewFamily(x.family, familyLandmarkOptions())
	require.NoError(t, err)
	changed, err := manager.Step(now)
	require.NoError(t, err)
	require.False(t, changed)
	x.publish(t, 1, x.appendCertificateEntry(t, 1, 0, now.Add(time.Hour)))
	x.rotate(t, 1)
	_, err = landmark.NewFamily(x.family, familyLandmarkOptions())
	require.ErrorIs(t, err, landmark.ErrManager)
	changed, err = manager.Step(now)
	require.NoError(t, err)
	require.True(t, changed)
	changed, err = manager.Step(now)
	require.NoError(t, err)
	require.False(t, changed)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, manager.Run(canceled, time.Second, 0), context.Canceled)
}
