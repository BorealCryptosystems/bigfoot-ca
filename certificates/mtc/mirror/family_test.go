// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

type familyFixture struct {
	family                     *Family
	ca, signer                 *cosign.Signer
	logPath, statePath, origin string
	fenced                     bool
}

func newFamilyFixture(t *testing.T) *familyFixture {
	return newFamilyFixtureProtocol(t, false)
}

func newFamilyFixtureProtocol(t *testing.T, fenced bool) *familyFixture {
	t.Helper()
	dir := t.TempDir()
	x := &familyFixture{
		logPath:   filepath.Join(dir, "logs.db"),
		statePath: filepath.Join(dir, "states.db"),
		origin:    "oid/1.3.6.1.4.1.32473.1.0.1",
		fenced:    fenced,
	}
	for _, item := range []struct {
		name        string
		destination **cosign.Signer
	}{
		{"oid/1.3.6.1.4.1.32473.1", &x.ca},
		{"oid/1.3.6.1.4.1.32473.2", &x.signer},
	} {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		*item.destination, err = cosign.NewSigner(item.name, key)
		require.NoError(t, err)
	}
	x.reopen(t)
	t.Cleanup(func() {
		if x.family != nil {
			require.NoError(t, x.family.Close())
		}
	})
	return x
}

func (x *familyFixture) reopen(t *testing.T) {
	t.Helper()
	var err error
	open := OpenFamily
	if x.fenced {
		open = OpenFencedFamily
	}
	x.family, err = open(x.logPath, x.statePath, x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 3, 1, 1)
	require.NoError(t, err)
}

func (x *familyFixture) close(t *testing.T) {
	t.Helper()
	require.NoError(t, x.family.Close())
	x.family = nil
}

func (x *familyFixture) request(t *testing.T, number uint16, content string) (checkpoint.Candidate, []ledger.Record, cosign.Signature) {
	t.Helper()
	wire, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte(content)})
	require.NoError(t, err)
	c := checkpoint.Candidate{
		State:        checkpoint.State{Origin: x.family.origin(number), Size: 1, Root: merkle.LeafHash(wire)},
		PreviousRoot: merkle.EmptyHash(),
	}
	id, err := c.ID()
	require.NoError(t, err)
	sig, err := x.ca.Sign(c.Origin, 42, 0, c.Size, c.Root)
	require.NoError(t, err)
	return c, []ledger.Record{{RequestID: id, Wire: wire}}, sig
}

func TestMirrorFamilyRotation(t *testing.T) {
	x := newFamilyFixture(t)
	first, err := x.family.Log(1)
	require.NoError(t, err)
	second, err := x.family.Log(2)
	require.NoError(t, err)
	state, _, found, err := second.LatestSignature()
	require.NoError(t, err)
	require.False(t, found)
	require.Zero(t, state.Size)
	c2, records2, sig2 := x.request(t, 2, "second")
	_, err = second.Apply(c2, records2, nil, sig2)
	require.Error(t, err, "empty predecessor is not full")
	c1, records1, sig1 := x.request(t, 1, "first")
	firstSignature, err := first.Apply(c1, records1, nil, sig1)
	require.NoError(t, err)
	original, err := first.CheckpointNote()
	require.NoError(t, err)
	_, err = second.Apply(c2, records1, nil, sig2)
	require.Error(t, err, "wrong entries must not initialize the next log")
	current, err := x.family.current()
	require.NoError(t, err)
	require.Equal(t, uint16(1), current)
	_, err = second.Apply(c2, records2, nil, sig2)
	require.NoError(t, err)
	_, err = first.Apply(c1, records1, nil, sig1)
	require.Error(t, err, "closed logs are observed rather than replayed")
	_, err = first.SignSubtree(c1.State, firstSignature, 0, 1, c1.Root, nil)
	require.NoError(t, err, "final landmark may finish after switching")
	for _, number := range []uint16{0, 4} {
		_, err := x.family.Log(number)
		require.Error(t, err)
	}
	reader, err := x.family.openReplica(1, false)
	require.NoError(t, err)
	require.Nil(t, reader.signer, "history holds no private signer")
	require.Error(t, reader.write(func(database.WriteTransaction) error { return nil }))
	require.NoError(t, reader.Close(), "borrowed close does not close the family")
	x.family.mu.Lock()
	finished := make(chan error, 1)
	go func() {
		note, err := first.CheckpointNote()
		if err == nil && !bytes.Equal(note, original) {
			err = ErrReplica
		}
		finished <- err
	}()
	select {
	case err := <-finished:
		x.family.mu.Unlock()
		require.NoError(t, err)
	case <-time.After(300 * time.Second):
		x.family.mu.Unlock()
		t.Fatal("historical read waited for the mutation lock")
	}
	x.close(t)
	x.reopen(t)
	first, err = x.family.Log(1)
	require.NoError(t, err)
	note, err := first.CheckpointNote()
	require.NoError(t, err)
	require.Equal(t, original, note)
	current, err = x.family.current()
	require.NoError(t, err)
	require.Equal(t, uint16(2), current)
}

func TestMirrorFamilyConcurrentRotation(t *testing.T) {
	x := newFamilyFixture(t)
	first, err := x.family.Log(1)
	require.NoError(t, err)
	c, records, ca := x.request(t, 1, "first")
	_, err = first.Apply(c, records, nil, ca)
	require.NoError(t, err)
	second, err := x.family.Log(2)
	require.NoError(t, err)
	a, ar, as := x.request(t, 2, "winner-a")
	b, br, bs := x.request(t, 2, "winner-b")
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, item := range []struct {
		c checkpoint.Candidate
		r []ledger.Record
		s cosign.Signature
	}{{a, ar, as}, {b, br, bs}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := second.Apply(item.c, item.r, nil, item.s)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	require.Equal(t, 1, successes)
	_, _, found, err := first.LatestSignature()
	require.NoError(t, err)
	require.True(t, found)
}

func TestMirrorFamilyPreparedGenesis(t *testing.T) {
	x := newFamilyFixture(t)
	first, err := x.family.Log(1)
	require.NoError(t, err)
	c, records, ca := x.request(t, 1, "first")
	_, err = first.Apply(c, records, nil, ca)
	require.NoError(t, err)
	// Persist the exact first half of next-log initialization, then close
	// both real stores. This is the interruption boundary before catalog.
	err = x.family.logs.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		return x.family.scope(x.family.logs, tx, tx, 2, ledger.LocalJournalTables(), func(_ database.ReadTransaction, write database.WriteTransaction) error {
			return ledger.InitializeLocalTransaction(write, x.family.origin(2), 1)
		})
	})
	require.NoError(t, err)
	x.close(t)
	x.reopen(t)
	second, err := x.family.Log(2)
	require.NoError(t, err)
	state, err := second.State()
	require.NoError(t, err)
	require.Zero(t, state.Size)
	c, records, ca = x.request(t, 2, "second")
	_, err = second.Apply(c, records, nil, ca)
	require.NoError(t, err)
}

func TestMirrorFamilyForeignAndCorruptStores(t *testing.T) {
	x, y := newFamilyFixture(t), newFamilyFixture(t)
	first, err := x.family.Log(1)
	require.NoError(t, err)
	c, records, ca := x.request(t, 1, "first")
	_, err = first.Apply(c, records, nil, ca)
	require.NoError(t, err)
	before, err := first.CheckpointNote()
	require.NoError(t, err)
	err = x.family.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		return x.family.scope(x.family.state, tx, tx, 2, mirrorFamilyTables(), func(_ database.ReadTransaction, write database.WriteTransaction) error {
			return write.Set(checkpointsBucket, []byte("orphan"), []byte("invalid"))
		})
	})
	require.NoError(t, err)
	second, err := x.family.Log(2)
	require.NoError(t, err)
	_, err = second.State()
	require.Error(t, err)
	after, err := first.CheckpointNote()
	require.NoError(t, err)
	require.Equal(t, before, after)
	x.close(t)
	y.close(t)
	_, err = OpenFamily(x.logPath, y.statePath, x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 3, 1, 1)
	require.Error(t, err, "different restoration partners")
	dir := t.TempDir()
	other, err := OpenFamily(filepath.Join(dir, "log.db"), filepath.Join(dir, "state.db"),
		x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 3, 1, 1)
	require.NoError(t, err)
	require.NoError(t, other.Close())
	_, err = OpenFamily(x.logPath, filepath.Join(dir, "state.db"), x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 3, 1, 1)
	require.Error(t, err, "same CA configuration still requires the original storage domain")
	_, err = OpenFamily(x.logPath, x.statePath, x.origin, x.ca.PublicName(), x.ca.Public(), y.signer, 3, 1, 1)
	require.Error(t, err, "new private signer cannot silently replace the current one")
	_, err = OpenFamily(x.logPath, x.statePath, x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 4, 1, 1)
	require.Error(t, err, "layout cannot change on reopen")
	_, err = Open(x.logPath, x.statePath, x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 1, 1)
	require.Error(t, err, "single-log opener must refuse the family")
	_, err = OpenFamily(x.logPath, filepath.Join(t.TempDir(), "missing.db"), x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 3, 1, 1)
	require.Error(t, err, "missing partner cannot reset the catalog")
	x.reopen(t)
}

func TestMirrorFamilyPendingCheckpoint(t *testing.T) {
	x := newFamilyFixture(t)
	first, err := x.family.Log(1)
	require.NoError(t, err)
	c1, records1, ca1 := x.request(t, 1, "first")
	_, err = first.Apply(c1, records1, nil, ca1)
	require.NoError(t, err)
	original, err := first.CheckpointNote()
	require.NoError(t, err)
	c2, records2, ca2 := x.request(t, 2, "second")
	x.family.mu.Lock()
	err = x.family.advance(1, 2)
	x.family.mu.Unlock()
	require.NoError(t, err)
	r, err := x.family.openReplica(2, true)
	require.NoError(t, err)
	// Persist the same records as Apply immediately before the mirror
	// signature. The restart uses real files, not a simulated storage layer.
	require.NoError(t, r.write(func(tx database.WriteTransaction) error {
		return tx.Set(metaBucket, pendingKey, encodePending(c2, ca2))
	}))
	require.NoError(t, r.log.AppendBatch(records2, c2))
	x.close(t)
	x.reopen(t)
	first, err = x.family.Log(1)
	require.NoError(t, err)
	actual, err := first.CheckpointNote()
	require.NoError(t, err)
	require.Equal(t, original, actual)
	second, err := x.family.Log(2)
	require.NoError(t, err)
	state, _, found, err := second.LatestSignature()
	require.NoError(t, err)
	require.False(t, found)
	require.Zero(t, state.Size)
	third, err := x.family.Log(3)
	require.NoError(t, err)
	c3, records3, ca3 := x.request(t, 3, "third")
	_, err = third.Apply(c3, records3, nil, ca3)
	require.Error(t, err, "pending predecessor cannot advance")
	_, err = second.Apply(c2, records2, nil, ca2)
	require.NoError(t, err, "only the exact MTC checkpoint is completed")
	state, _, found, err = second.LatestSignature()
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, c2.State, state)
}

func TestMirrorFamilyRejectsLegacyAndDirtyGenesis(t *testing.T) {
	x := newFamilyFixture(t)
	dir := t.TempDir()
	logPath, statePath := filepath.Join(dir, "log.db"), filepath.Join(dir, "state.db")
	legacy, err := Open(logPath, statePath, x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 1, 1)
	require.NoError(t, err)
	require.NoError(t, legacy.Close())
	_, err = OpenFamily(logPath, statePath, x.origin, x.ca.PublicName(), x.ca.Public(), x.signer, 3, 1, 1)
	require.Error(t, err, "legacy schema must not be converted")
	require.NoError(t, x.family.logs.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
		return x.family.scope(x.family.logs, tx, tx, 2, ledger.LocalJournalTables(), func(_ database.ReadTransaction, write database.WriteTransaction) error {
			if err := ledger.InitializeLocalTransaction(write, x.family.origin(2), 1); err != nil {
				return err
			}
			frontier := make([]byte, 48*32)
			frontier[0] = 1
			return write.Set(metaBucket, []byte("frontier"), frontier)
		})
	}))
	second, err := x.family.Log(2)
	require.NoError(t, err)
	_, err = second.State()
	require.Error(t, err, "a prepared genesis must be exact, not only an empty root")
}
