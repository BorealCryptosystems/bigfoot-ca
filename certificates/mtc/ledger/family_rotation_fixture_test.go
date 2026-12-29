// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger_test

import (
	"context"
	"crypto"
	"crypto/sha256"
	"path/filepath"
	"testing"

	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type rotationFixture struct {
	owner, viewOwner        *authoritydb.DB
	ownerConfig, viewConfig *authoritydb.Config
	config                  ledger.NoSQLFamilyConfig
	viewsConfig             cosign.FamilyViewConfig
	family                  *ledger.NoSQLFamily
	views                   *cosign.NoSQLFamilyViews
	guard                   *guard.Family
	mirror                  *mirror.Family
	ca, mirrorSigner        *cosign.Signer
	caPrivate               crypto.Signer
	mirrorID                []byte
}

// The adapter delegates to the actual independent guard store; it only adds
// the context parameter required by the view's in-process transport interface.
type familyGuardReader struct{ store *guard.Store }

func (g familyGuardReader) Lookup(ctx context.Context, id [32]byte) (guard.Reservation, bool, error) {
	if err := ctx.Err(); err != nil {
		return guard.Reservation{}, false, err
	}
	return g.store.Lookup(id)
}

func newRotationFixture(t *testing.T, driver string) *rotationFixture {
	t.Helper()
	return newRotationFixtureCapacity(t, driver, 1)
}

func newRotationFixtureCapacity(t *testing.T, driver string, capacity uint64) *rotationFixture {
	t.Helper()
	x := &rotationFixture{mirrorID: []byte{1, 2, 4}}
	x.owner, x.ownerConfig, x.config = familyFixture(t, driver)
	x.config.Capacity = capacity
	for _, item := range []struct {
		id []byte
		to **cosign.Signer
	}{{x.config.CAID, &x.ca}, {x.mirrorID, &x.mirrorSigner}} {
		name, err := certificate.Name(item.id)
		require.NoError(t, err)
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		if item.to == &x.ca {
			x.caPrivate = key
		}
		*item.to, err = cosign.NewSigner(name, key)
		require.NoError(t, err)
	}
	x.config.CAPublicHash = sha256.Sum256(x.ca.Public().Bytes())
	domain, err := uuid.NewRandom()
	require.NoError(t, err)
	identity, err := x.config.Identity(domain)
	require.NoError(t, err)
	origin, err := certificate.LogOrigin(x.config.CAID, 1)
	require.NoError(t, err)
	x.viewsConfig = cosign.FamilyViewConfig{
		FirstOrigin: origin, FamilyHash: identity.Hash, CAPublicHash: x.config.CAPublicHash,
		Last: x.config.Last, Capacity: x.config.Capacity,
	}
	x.viewConfig = &authoritydb.Config{Type: driver, DataSource: filepath.Join(t.TempDir(), "independent-view")}
	x.viewOwner, err = authoritydb.OpenForRole(x.viewConfig)
	require.NoError(t, err)
	for _, table := range cosign.NoSQLFamilyViewTables() {
		require.NoError(t, x.viewOwner.CreateTable(table))
	}
	t.Cleanup(func() {
		require.NoError(t, x.viewOwner.Shutdown())
		require.NoError(t, x.owner.Shutdown())
	})
	// Independent genesis is durable before the authority role is published.
	x.views, err = cosign.InitializeLocalFamilyViews(t.Context(), x.viewOwner, x.viewsConfig)
	require.NoError(t, err)
	require.NoError(t, x.views.Empty(t.Context(), 1))
	x.family, err = ledger.InitializeLocalNoSQLFamily(t.Context(), x.owner, x.config, domain,
		[][]byte{familyRoleTable}, familyRolePublication())
	require.NoError(t, err)
	dir := t.TempDir()
	x.guard, err = guard.OpenFamily(filepath.Join(dir, "guard"), origin, x.config.Last, capacity, capacity)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, x.guard.Close()) })
	x.mirror, err = mirror.OpenFamily(filepath.Join(dir, "mirror-log"), filepath.Join(dir, "mirror-state"),
		origin, x.ca.PublicName(), x.ca.Public(), x.mirrorSigner, x.config.Last, capacity, int(capacity))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, x.mirror.Close()) })
	return x
}

func (x *rotationFixture) append(t *testing.T, number uint16) *ledger.NoSQLJournal {
	t.Helper()
	j, err := x.family.Journal(t.Context(), number, 65535, 65535)
	require.NoError(t, err)
	wire, err := merkle.MarshalLogEntry(merkle.LogEntry{Type: 1, Data: []byte{byte(number)}})
	require.NoError(t, err)
	index, err := j.AppendAuthorizedIssuance([32]byte{byte(number)},
		func(uint64) ([]byte, []byte, error) { return wire, []byte("public test payload"), nil },
		func(uint64, []byte) error { return ledger.ErrConflict })
	require.NoError(t, err)
	require.Zero(t, index)
	return j
}

func (x *rotationFixture) publish(t *testing.T, number uint16, j *ledger.NoSQLJournal) []byte {
	t.Helper()
	prepared, found, err := j.Prepare(x.config.Capacity)
	require.NoError(t, err)
	require.True(t, found)
	require.Zero(t, prepared.Candidate.PreviousSize, "fixture publishes one complete checkpoint per log")
	g, err := x.guard.Log(number)
	require.NoError(t, err)
	_, err = g.Reserve(prepared.ID, prepared.Candidate, nil)
	require.NoError(t, err)
	view, err := x.views.View(t.Context(), number, x.ca, familyGuardReader{g})
	require.NoError(t, err)
	caSig, err := view.SignCheckpoint(t.Context(), prepared.ID, prepared.Candidate, nil, 42)
	require.NoError(t, err)
	m, err := x.mirror.Log(number)
	require.NoError(t, err)
	records, err := j.MirrorRecords(0, prepared.Candidate.Size, int(x.config.Capacity))
	require.NoError(t, err)
	mirrorSig, err := m.Apply(prepared.Candidate, records, nil, caSig)
	require.NoError(t, err)
	require.NoError(t, g.Confirm(prepared.ID))
	reservation, found, err := g.Lookup(prepared.ID)
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, j.Publish(prepared, reservation, caSig, mirrorSig, x.ca.Public(), x.mirrorSigner.Public()))
	_, note, found, err := j.PublishedCheckpoint()
	require.NoError(t, err)
	require.True(t, found)
	return note
}

func (x *rotationFixture) rotate(t *testing.T, from uint16) uint16 {
	t.Helper()
	next, err := x.family.Rotate(t.Context(), from, x.views, x.ca.Public(), x.mirrorID, x.mirrorSigner.Public())
	require.NoError(t, err)
	return next
}

func (x *rotationFixture) reopen(t *testing.T) {
	t.Helper()
	require.NoError(t, x.owner.Shutdown())
	require.NoError(t, x.viewOwner.Shutdown())
	var err error
	x.owner, err = authoritydb.OpenForRole(x.ownerConfig)
	require.NoError(t, err)
	x.viewOwner, err = authoritydb.OpenForRole(x.viewConfig)
	require.NoError(t, err)
	x.family, err = ledger.OpenLocalNoSQLFamily(t.Context(), x.owner, x.config)
	require.NoError(t, err)
	x.views, err = cosign.OpenLocalFamilyViews(t.Context(), x.viewOwner, x.viewsConfig)
	require.NoError(t, err)
}
