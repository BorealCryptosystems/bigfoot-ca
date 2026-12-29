// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestNoSQLFamilyCapacityRotation(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			var notes [][]byte
			for number := uint16(1); number <= 3; number++ {
				j := x.append(t, number)
				_, err := x.family.Rotate(t.Context(), number, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
				require.Error(t, err, "a full unpublished journal must not rotate")
				notes = append(notes, x.publish(t, number, j))
				if number == 3 {
					_, err := x.family.Rotate(t.Context(), number, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
					require.ErrorIs(t, err, ledger.ErrLimit)
					break
				}
				require.Equal(t, number+1, x.rotate(t, number))
				_, err = j.AppendAuthorizedIssuance([32]byte{99},
					func(uint64) ([]byte, []byte, error) {
						t.Fatal("closed builder invoked")
						return nil, nil, nil
					},
					func(uint64, []byte) error { return ledger.ErrConflict })
				require.ErrorIs(t, err, ledger.ErrClosedJournal)
				// The final landmark has not been allocated; rotation did not wait for it.
				_, _, err = j.LandmarkPair(1)
				require.Error(t, err)
				stored, err := x.family.Closed(t.Context(), number, x.ca.Public())
				require.NoError(t, err)
				require.Equal(t, notes[number-1], stored.Note)
				entry, err := j.Entry(0)
				require.NoError(t, err)
				require.NotEmpty(t, entry)
			}
			x.reopen(t)
			_, current, err := x.family.Current(t.Context())
			require.NoError(t, err)
			require.Equal(t, uint16(3), current)
			for number := uint16(1); number < current; number++ {
				stored, err := x.family.Closed(t.Context(), number, x.ca.Public())
				require.NoError(t, err)
				require.Equal(t, notes[number-1], stored.Note)
				require.Equal(t, x.mirrorSigner.Public().Bytes(), stored.MirrorPublic)
				old, err := x.family.Journal(t.Context(), number, 65535, 65535)
				require.NoError(t, err)
				state, note, found, err := old.PublishedCheckpoint()
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, stored.State, state)
				require.Equal(t, stored.Note, note)
			}
		})
	}
}

func TestNoSQLFamilyRotationRefusals(t *testing.T) {
	x := newRotationFixture(t, "bbolt")
	_, err := x.family.Rotate(t.Context(), 1, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
	require.Error(t, err)
	j := x.append(t, 1)
	x.publish(t, 1, j)
	_, err = x.family.Rotate(t.Context(), 2, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
	require.ErrorIs(t, err, ledger.ErrClosedJournal)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = x.family.Rotate(canceled, 1, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
	require.ErrorIs(t, err, context.Canceled)
	_, err = x.family.Rotate(t.Context(), 1, x.views, x.mirrorSigner.Public(), x.mirrorID, x.ca.Public())
	require.Error(t, err)
	_, err = x.family.Rotate(t.Context(), 1, x.views, x.ca.Public(), []byte{8}, x.mirrorSigner.Public())
	require.Error(t, err)
	other := newRotationFixture(t, "bbolt")
	_, err = x.family.Rotate(t.Context(), 1, other.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
	require.Error(t, err)
	// A damaged original note must not become a historical trusted record.
	key := append([]byte{1, 0, 1}, []byte("published-checkpoint")...)
	original, err := x.owner.Get(ledger.NoSQLJournalTable(), key)
	require.NoError(t, err)
	damaged := bytes.Clone(original)
	damaged[len(damaged)-3] ^= 1
	require.NoError(t, x.owner.Set(ledger.NoSQLJournalTable(), key, damaged))
	_, err = x.family.Rotate(t.Context(), 1, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
	require.Error(t, err)
	require.NoError(t, x.owner.Set(ledger.NoSQLJournalTable(), key, original))
	viewKey := append([]byte{1, 0, 1}, []byte("current")...)
	viewHead, err := x.viewOwner.Get(cosign.NoSQLViewTable(), viewKey)
	require.NoError(t, err)
	wrongHead := bytes.Clone(viewHead)
	wrongHead[len(wrongHead)-1] ^= 1
	require.NoError(t, x.viewOwner.Set(cosign.NoSQLViewTable(), viewKey, wrongHead))
	_, err = x.family.Rotate(t.Context(), 1, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
	require.Error(t, err, "an inconsistent independent head must prevent rotation")
	require.NoError(t, x.viewOwner.Set(cosign.NoSQLViewTable(), viewKey, viewHead))
	_, current, err := x.family.Current(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint16(1), current)
	require.Error(t, x.views.Empty(t.Context(), 2))
	require.Equal(t, uint16(2), x.rotate(t, 1))
}

type rotationCommitFault struct {
	*authoritydb.DB
	after  bool
	calls  int
	active bool
}

func (p *rotationCommitFault) UpdateContext(ctx context.Context, tx *database.Tx) error {
	p.calls++
	if !p.active {
		return p.DB.UpdateContext(ctx, tx)
	}
	p.active = false
	if p.after {
		if err := p.DB.UpdateContext(ctx, tx); err != nil {
			return err
		}
	}
	return errors.New("injected loss of authority transaction reply")
}

func TestNoSQLFamilyRotationAuthorityFailure(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		for _, after := range []bool{false, true} {
			t.Run(driver+map[bool]string{false: "/before", true: "/after"}[after], func(t *testing.T) {
				x := newRotationFixture(t, driver)
				x.publish(t, 1, x.append(t, 1))
				probe := &rotationCommitFault{DB: x.owner, active: true, after: after}
				family, err := ledger.OpenLocalNoSQLFamily(t.Context(), probe, x.config)
				require.NoError(t, err)
				_, err = family.Rotate(t.Context(), 1, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
				require.ErrorIs(t, err, ledger.ErrUncertain)
				require.Equal(t, 1, probe.calls, "the transaction must not be repeated")
				require.NoError(t, x.views.Empty(t.Context(), 2))
				_, current, err := family.Current(t.Context())
				require.NoError(t, err)
				if after {
					require.Equal(t, uint16(2), current)
					_, err := family.Closed(t.Context(), 1, x.ca.Public())
					require.NoError(t, err)
					_, err = family.Rotate(t.Context(), 1, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
					require.ErrorIs(t, err, ledger.ErrClosedJournal)
					require.Equal(t, 1, probe.calls)
				} else {
					require.Equal(t, uint16(1), current)
					_, err := family.Journal(t.Context(), 2, 65535, 65535)
					require.Error(t, err)
					// A separate new demand can use the exact empty orphan;
					// no signing call or issuance is resumed by this transition.
					require.Equal(t, uint16(2), x.rotate(t, 1))
				}
			})
		}
	}
}

func TestNoSQLFamilyRotationConcurrent(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			x.publish(t, 1, x.append(t, 1))
			var wg sync.WaitGroup
			results := make(chan error, 6)
			for range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := x.family.Rotate(t.Context(), 1, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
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
					require.ErrorIs(t, err, ledger.ErrClosedJournal)
				}
			}
			require.Equal(t, 1, successes)
			next, err := x.family.Journal(t.Context(), 2, 65535, 65535)
			require.NoError(t, err)
			state, err := next.State()
			require.NoError(t, err)
			require.Zero(t, state.Size)
		})
	}
}

func TestNoSQLFamilyViewGenesisValidation(t *testing.T) {
	x := newRotationFixture(t, "bbolt")
	require.Error(t, x.views.PrepareGenesis(t.Context(), 2))
	require.Error(t, x.views.PrepareGenesis(t.Context(), 3))
	g, err := x.guard.Log(1)
	require.NoError(t, err)
	_, err = x.views.View(t.Context(), 1, x.mirrorSigner, familyGuardReader{g})
	require.Error(t, err)
	_, err = x.views.View(t.Context(), 2, x.ca, familyGuardReader{g})
	require.Error(t, err)
	x.publish(t, 1, x.append(t, 1))
	require.NoError(t, x.views.PrepareGenesis(t.Context(), 2))
	require.NoError(t, x.views.PrepareGenesis(t.Context(), 2))
	x.rotate(t, 1)
	second := x.append(t, 2)
	prepared, found, err := second.Prepare(1)
	require.NoError(t, err)
	require.True(t, found)
	secondGuard, err := x.guard.Log(2)
	require.NoError(t, err)
	_, err = secondGuard.Reserve(prepared.ID, prepared.Candidate, nil)
	require.NoError(t, err)
	wrongGuard, err := x.views.View(t.Context(), 2, x.ca, familyGuardReader{g})
	require.NoError(t, err)
	_, err = wrongGuard.SignCheckpoint(t.Context(), prepared.ID, prepared.Candidate, nil, 42)
	require.Error(t, err, "a reservation in log two cannot be read from log one")
	x.publish(t, 2, second)
	require.Error(t, x.views.PrepareGenesis(t.Context(), 2), "an advanced view is not an empty orphan")
	// Current signing trouble leaves the older complete head readable.
	pendingKey := append([]byte{1, 0, 2}, []byte("pending")...)
	require.NoError(t, x.viewOwner.Set(cosign.NoSQLViewTable(), pendingKey, []byte("damaged")))
	_, err = x.views.Head(t.Context(), 2, x.ca.Public())
	require.Error(t, err)
	head, err := x.views.Head(t.Context(), 1, x.ca.Public())
	require.NoError(t, err)
	require.Equal(t, uint64(1), head.Size)
}

func TestNoSQLFamilyViewRefusals(t *testing.T) {
	x := newRotationFixture(t, "bbolt")
	for _, change := range []func(*cosign.FamilyViewConfig){
		func(c *cosign.FamilyViewConfig) { c.FamilyHash[0] ^= 1 },
		func(c *cosign.FamilyViewConfig) { c.CAPublicHash[0] ^= 1 },
		func(c *cosign.FamilyViewConfig) { c.Capacity++ },
		func(c *cosign.FamilyViewConfig) { c.Last++ },
		func(c *cosign.FamilyViewConfig) { c.FirstOrigin = "other.example.0.1" },
	} {
		cfg := x.viewsConfig
		change(&cfg)
		_, err := cosign.OpenLocalFamilyViews(t.Context(), x.viewOwner, cfg)
		require.Error(t, err)
	}
	_, err := cosign.InitializeLocalFamilyViews(t.Context(), x.viewOwner, x.viewsConfig)
	require.Error(t, err)
	g, err := x.guard.Log(1)
	require.NoError(t, err)
	_, err = x.views.View(t.Context(), 1, &cosign.Signer{}, familyGuardReader{g})
	require.Error(t, err)
	_, err = x.views.Head(t.Context(), 1, nil)
	require.Error(t, err)
	for _, number := range []uint16{0, 4} {
		require.Error(t, x.views.Empty(t.Context(), number))
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, x.views.PrepareGenesis(canceled, 2), context.Canceled)
	// Existing unprefixed records cannot be silently relabeled as a family.
	legacy, _, _ := familyFixture(t, "bbolt")
	for _, table := range cosign.NoSQLFamilyViewTables() {
		require.NoError(t, legacy.CreateTable(table))
	}
	tx := new(database.Tx)
	require.NoError(t, cosign.AddInitialNoSQLViewState(tx, x.viewsConfig.FirstOrigin))
	require.NoError(t, legacy.Update(tx))
	_, err = cosign.InitializeLocalFamilyViews(t.Context(), legacy, x.viewsConfig)
	require.Error(t, err)
	require.NoError(t, cosign.EmptyNoSQLViewReady(legacy, x.viewsConfig.FirstOrigin))
}

func TestNoSQLFamilyClosedRecordRefusals(t *testing.T) {
	x := newRotationFixture(t, "bbolt")
	x.publish(t, 1, x.append(t, 1))
	x.rotate(t, 1)
	table, key := []byte("mtc_family_logs"), []byte{0, 1}
	original, err := x.owner.Get(table, key)
	require.NoError(t, err)
	for _, change := range []func(*ledger.ClosedFamilyLog){
		func(r *ledger.ClosedFamilyLog) { r.FamilyHash[0] ^= 1 },
		func(r *ledger.ClosedFamilyLog) { r.Number = 2 },
		func(r *ledger.ClosedFamilyLog) { r.MirrorAlgorithm = "other" },
		func(r *ledger.ClosedFamilyLog) { r.MirrorPublic[0] ^= 1 },
		func(r *ledger.ClosedFamilyLog) { r.MirrorID = []byte{9} },
		func(r *ledger.ClosedFamilyLog) { r.State.Size++ },
		func(r *ledger.ClosedFamilyLog) { r.Note[len(r.Note)-3] ^= 1 },
	} {
		var record ledger.ClosedFamilyLog
		require.NoError(t, json.Unmarshal(original, &record))
		change(&record)
		raw, err := json.Marshal(record)
		require.NoError(t, err)
		require.NoError(t, x.owner.Set(table, key, raw))
		_, err = x.family.Closed(t.Context(), 1, x.ca.Public())
		require.Error(t, err)
	}
	require.NoError(t, x.owner.Set(table, key, original))
	_, err = x.family.Closed(t.Context(), 1, x.ca.Public())
	require.NoError(t, err)
}
