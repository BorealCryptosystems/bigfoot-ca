// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"context"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func mirrorRoleChange(previous string) *database.Tx {
	tx := new(database.Tx)
	tx.Cmp(familyRoleTable, []byte("role"), []byte(previous))
	tx.Set(familyRoleTable, []byte("role"), []byte("replacement-mirror"))
	return tx
}

// A same-key refresh exercises the storage transaction; the CA integration
// test independently authenticates a checkpoint from a genuinely new key.
func mirrorReplacement(t *testing.T, x *rotationFixture, number uint16) ledger.CurrentMirrorReplacement {
	t.Helper()
	j, err := x.family.Journal(t.Context(), number, 65535, 65535)
	require.NoError(t, err)
	head, note, _, err := j.PublishedCheckpoint()
	require.NoError(t, err)
	record := ledger.LocalPublicRecord{CheckedSize: head.Size, CheckedRoot: head.Root, Note: note}
	require.NoError(t, j.StoreLocalPublicRecord(t.Context(), nil, record))
	_, token, err := j.LocalPublicRecord(t.Context())
	require.NoError(t, err)
	replacement := ledger.CurrentMirrorReplacement{PreviousMirrorID: x.mirrorID, PreviousMirrorPublic: x.mirrorSigner.Public().Bytes(), Number: number, Head: head, PreviousNote: note, PublicToken: token}
	if head.Size != 0 {
		text, err := cosign.NoteText(head.Origin, head.Size, head.Root)
		require.NoError(t, err)
		replacement.Note = append(text, '\n')
		for _, signer := range []*cosign.Signer{x.ca, x.mirrorSigner} {
			signature, err := signer.Sign(head.Origin, 43, 0, head.Size, head.Root)
			require.NoError(t, err)
			line, err := signer.NoteLine(signature)
			require.NoError(t, err)
			replacement.Note = append(replacement.Note, line...)
		}
	}
	return replacement
}

func assertMirrorReplacement(t *testing.T, family *ledger.NoSQLFamily, owner database.DB,
	replacement ledger.CurrentMirrorReplacement, committed bool,
) {
	t.Helper()
	j, err := family.Journal(t.Context(), replacement.Number, 65535, 65535)
	require.NoError(t, err)
	head, note, _, err := j.PublishedCheckpoint()
	require.NoError(t, err)
	require.Equal(t, replacement.Head, head)
	record, token, err := j.LocalPublicRecord(t.Context())
	require.NoError(t, err)
	require.Equal(t, head.Size, record.CheckedSize)
	require.Equal(t, head.Root, record.CheckedRoot)
	historical, present, err := j.HistoricalMirror(t.Context(), replacement.PreviousMirrorID)
	require.NoError(t, err)
	require.Equal(t, committed && head.Size > 0, present)
	if present {
		require.Equal(t, replacement.PreviousMirrorID, historical.ID)
		require.Equal(t, replacement.PreviousMirrorPublic, historical.Public)
		require.Equal(t, head.Size, historical.Through)
	}

	role, err := owner.Get(familyRoleTable, []byte("role"))
	require.NoError(t, err)
	if committed {
		require.Equal(t, replacement.Note, note)
		require.Empty(t, record.Note)
		require.Equal(t, "replacement-mirror", string(role))
	} else {
		require.Equal(t, replacement.PreviousNote, note)
		require.Equal(t, replacement.PublicToken, token)
		require.Equal(t, "mtc-authority", string(role))
	}
}

func TestNoSQLFamilyMirrorReplacement(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			x.publish(t, 1, x.append(t, 1))
			closed := mirrorReplacement(t, x, 1)
			require.Equal(t, uint16(2), x.rotate(t, 1))
			x.publish(t, 2, x.append(t, 2))
			replacement := mirrorReplacement(t, x, 2)
			shared := [][]byte{familyRoleTable}
			// The failing metadata compare follows the journal writes in the combined
			// transaction. Actual drivers must roll back every preceding mutation.
			_, err := x.family.ReplaceCurrentMirror(t.Context(), x.owner, replacement, shared, mirrorRoleChange("wrong"))
			require.ErrorIs(t, err, ledger.ErrConflict)
			assertMirrorReplacement(t, x.family, x.owner, replacement, false)
			for _, alter := range []func(*ledger.CurrentMirrorReplacement){
				func(r *ledger.CurrentMirrorReplacement) { r.Number = 1 },
				func(r *ledger.CurrentMirrorReplacement) { r.Head.Size++ },
				func(r *ledger.CurrentMirrorReplacement) { r.PreviousNote = nil },
				func(r *ledger.CurrentMirrorReplacement) { r.PublicToken = nil },
			} {
				invalid := replacement
				alter(&invalid)
				_, err := x.family.ReplaceCurrentMirror(t.Context(), x.owner, invalid, shared, mirrorRoleChange("mtc-authority"))
				require.Error(t, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = x.family.ReplaceCurrentMirror(ctx, x.owner, replacement, shared, mirrorRoleChange("mtc-authority"))
			require.ErrorIs(t, err, context.Canceled)
			_, err = x.family.ReplaceCurrentMirror(t.Context(), x.viewOwner, replacement, shared, mirrorRoleChange("mtc-authority"))
			require.Error(t, err)
			_, err = x.family.ReplaceCurrentMirror(t.Context(), x.owner, replacement, ledger.NoSQLFamilyTables(), mirrorRoleChange("mtc-authority"))
			require.ErrorIs(t, err, ledger.ErrCorrupt)
			foreign := new(database.Tx)
			foreign.Set([]byte("foreign"), []byte("key"), []byte("value"))
			_, err = x.family.ReplaceCurrentMirror(t.Context(), x.owner, replacement, shared, foreign)
			require.ErrorIs(t, err, ledger.ErrCorrupt)
			assertMirrorReplacement(t, x.family, x.owner, replacement, false)
			tx := mirrorRoleChange("mtc-authority")
			_, err = x.family.ReplaceCurrentMirror(t.Context(), x.owner, replacement, shared, tx)
			require.NoError(t, err)
			require.Equal(t, mirrorRoleChange("mtc-authority"), tx, "caller transaction is not mutated")
			assertMirrorReplacement(t, x.family, x.owner, replacement, true)
			x.reopen(t)
			assertMirrorReplacement(t, x.family, x.owner, replacement, true)
			old, err := x.family.Journal(t.Context(), 1, 65535, 65535)
			require.NoError(t, err)
			head, note, found, err := old.PublishedCheckpoint()
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, closed.Head, head)
			require.Equal(t, closed.PreviousNote, note)
			_, token, err := old.LocalPublicRecord(t.Context())
			require.NoError(t, err)
			require.Equal(t, closed.PublicToken, token, "closed promotion remains byte-identical")
			_, err = x.family.ReplaceCurrentMirror(t.Context(), x.owner, replacement, shared, mirrorRoleChange("mtc-authority"))
			require.ErrorIs(t, err, ledger.ErrConflict)
			assertMirrorReplacement(t, x.family, x.owner, replacement, true)
		})
	}
}

func TestNoSQLFamilyMirrorReplacementFailure(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		for _, after := range []bool{false, true} {
			t.Run(driver+map[bool]string{false: "/before", true: "/after"}[after], func(t *testing.T) {
				x := newRotationFixture(t, driver)
				x.publish(t, 1, x.append(t, 1))
				replacement := mirrorReplacement(t, x, 1)
				probe := &rotationCommitFault{DB: x.owner, active: true, after: after}
				family, err := ledger.OpenLocalNoSQLFamily(t.Context(), probe, x.config)
				require.NoError(t, err)
				_, err = family.ReplaceCurrentMirror(t.Context(), probe, replacement, [][]byte{familyRoleTable}, mirrorRoleChange("mtc-authority"))
				require.ErrorIs(t, err, ledger.ErrUncertain)
				require.Equal(t, 1, probe.calls)
				assertMirrorReplacement(t, family, probe, replacement, after)
				require.Equal(t, 1, probe.calls, "observation never repeats the uncertain transaction")
				x.reopen(t)
				assertMirrorReplacement(t, x.family, x.owner, replacement, after)
			})
		}
	}
}

func TestNoSQLFamilyEmptyMirrorReplacement(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			x := newRotationFixture(t, driver)
			replacement := mirrorReplacement(t, x, 1)
			invalid := replacement
			invalid.Note = []byte("not a signature of an empty tree")
			_, err := x.family.ReplaceCurrentMirror(t.Context(), x.owner, invalid, [][]byte{familyRoleTable}, mirrorRoleChange("mtc-authority"))
			require.ErrorIs(t, err, ledger.ErrConflict)
			assertMirrorReplacement(t, x.family, x.owner, replacement, false)
			_, err = x.family.ReplaceCurrentMirror(t.Context(), x.owner, replacement, [][]byte{familyRoleTable}, mirrorRoleChange("mtc-authority"))
			require.NoError(t, err)
			x.reopen(t)
			assertMirrorReplacement(t, x.family, x.owner, replacement, true)
		})
	}
}

func TestMirrorReplacementRetiresOnlyLDPNote(t *testing.T) {
	for _, driver := range []string{"bbolt", "badger", "badgerv2"} {
		for _, damage := range []string{"intact", "absent", "corrupt"} {
			t.Run(driver+"/"+damage, func(t *testing.T) {
				x := newRotationFixtureCapacity(t, driver, 2)
				now := time.Now().UTC().Truncate(time.Second)
				j := x.appendCertificateEntry(t, 1, 0, now.Add(2*time.Hour))
				x.appendCertificateEntry(t, 1, 1, now.Add(2*time.Hour))
				x.publish(t, 1, j)
				options := familyLandmarkOptions()
				options.MaxScanEntries = 2
				allocateFamilyLandmark(t, x, now, options)
				replacement := mirrorReplacement(t, x, 1)
				s, err := ledger.OpenLDPStore(j)
				require.NoError(t, err)
				ctx := t.Context()
				require.NoError(t, s.SelectLDP(ctx, nil, nil, replacement.Head, replacement.PreviousNote, now, 2))
				initial, token, err := s.LDPSelection(ctx)
				require.NoError(t, err)
				require.NotEmpty(t, token)
				shared := [][]byte{familyRoleTable}
				_, err = x.family.ReplaceCurrentMirror(ctx, x.owner, replacement, shared, mirrorRoleChange("wrong"))
				require.ErrorIs(t, err, ledger.ErrConflict)
				require.NoError(t, s.CheckLDPSelection(token))
				// Keep the receipt intact. Either a deleted or a damaged
				// public copy must still allow retiring the old signatures.
				table := ledger.NoSQLJournalTable()
				scoped, err := logstore.New(x.owner, 1, [][]byte{table}, nil)
				require.NoError(t, err)
				require.NoError(t, scoped.Del(table, []byte("LDP-v3-receipt")))
				_, err = x.family.ReplaceCurrentMirror(ctx, x.owner, replacement, shared, mirrorRoleChange("mtc-authority"))
				require.ErrorIs(t, err, ledger.ErrCorrupt)
				require.NoError(t, scoped.Set(table, []byte("LDP-v3-receipt"), token))
				require.NoError(t, s.CheckLDPSelection(token))
				switch damage {
				case "absent":
					require.NoError(t, scoped.Del(table, []byte("LDP-v3")))
				case "corrupt":
					require.NoError(t, scoped.Set(table, []byte("LDP-v3"), []byte{1}))
				}
				_, err = x.family.ReplaceCurrentMirror(ctx, x.owner, replacement, shared, mirrorRoleChange("mtc-authority"))
				require.NoError(t, err)
				require.ErrorIs(t, s.CheckLDPSelection(token), ledger.ErrConflict)
				retired, token, err := s.LDPSelection(ctx)
				require.NoError(t, err)
				require.True(t, retired.Retired)
				require.Empty(t, retired.Note)
				require.Equal(t, initial.Positions, retired.Positions)
				require.NoError(t, s.SelectLDP(ctx, nil, token, replacement.Head, replacement.Note, now.Add(time.Second), 2))
				current, token, err := s.LDPSelection(ctx)
				require.NoError(t, err)
				require.False(t, current.Retired)
				require.Equal(t, replacement.Note, current.Note)
				require.Equal(t, initial.Positions, current.Positions)
				require.Equal(t, initial.Extended, current.Extended)
				_, status, err := s.LDPIndex(0, replacement.Head.Size, token)
				require.NoError(t, err)
				require.Equal(t, ledger.LDPIndexComplete, status)
			})
		}
	}
}
