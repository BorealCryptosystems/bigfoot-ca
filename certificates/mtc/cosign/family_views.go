// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

var familyViewTable = []byte("mtc_view_family")
var familyViewIdentityKey = []byte("identity")

// FamilyViewConfig binds the independent signing store to the authority's
// immutable family identity. FamilyHash comes from that verified identity,
// not a request. FirstOrigin is the canonical log-one origin. Store-domain
// independence and authority-role authorization remain the caller's checks.
type FamilyViewConfig struct {
	FirstOrigin  string
	FamilyHash   [32]byte
	CAPublicHash [32]byte
	Last         uint16
	Capacity     uint64
}

func (c FamilyViewConfig) layout() logstore.Layout {
	return logstore.Layout{First: 1, Last: c.Last, Capacity: c.Capacity}
}

func (c FamilyViewConfig) identity() ([]byte, error) {
	if c.Last <= 1 || c.Capacity == 0 || c.Capacity > merkle.MaxTreeSize ||
		c.FamilyHash == [32]byte{} || c.CAPublicHash == [32]byte{} ||
		!strings.HasSuffix(c.FirstOrigin, ".0.1") ||
		(checkpoint.State{Origin: c.FirstOrigin, Root: merkle.EmptyHash()}).Validate() != nil {
		return nil, ErrView
	}
	raw := []byte{1}
	raw = append(raw, c.FamilyHash[:]...)
	raw = append(raw, c.CAPublicHash[:]...)
	return append(raw, c.FirstOrigin...), nil
}

func (c FamilyViewConfig) origin(number uint16) string {
	return strings.TrimSuffix(c.FirstOrigin, ".1") + "." + strconv.FormatUint(uint64(number), 10)
}

// NoSQLFamilyViews borrows the independent owner without retaining any
// signer, per-log engine or background worker. Opening is read-only.
type NoSQLFamilyViews struct {
	fenced bool
	store  database.DB
	config FamilyViewConfig
}

// NoSQLFamilyViewTables names the tables created by the offline initializer.
func NoSQLFamilyViewTables() [][]byte {
	return [][]byte{NoSQLViewTable(), logstore.LayoutTable(), bytes.Clone(familyViewTable)}
}

// InitializeLocalFamilyViews publishes the family marker and first empty view
// before authority publication. The caller exclusively owns this fresh store.
// Existing layouts, including single-log data, are refused without migration.
func InitializeLocalFamilyViews(ctx context.Context, store database.DB, config FamilyViewConfig) (*NoSQLFamilyViews, error) {
	return InitializeFamilyViewsPublication(ctx, store, config, nil, new(database.Tx))
}

// InitializeFamilyViewsPublication includes the caller's initialization marker
// and public domain identity in the same transaction as the first family view.
// The caller exclusively owns a verified empty target and lists every shared
// publication table. The transaction is neither modified nor retried.
func InitializeFamilyViewsPublication(ctx context.Context, store database.DB, config FamilyViewConfig,
	shared [][]byte, publication *database.Tx,
) (*NoSQLFamilyViews, error) {
	if ctx == nil || nilNoSQLViewStore(store) || publication == nil {
		return nil, ErrView
	}
	identity, err := config.identity()
	if err != nil {
		return nil, err
	}
	inspector, ok := store.(interface{ HasAny([]byte) (bool, error) })
	if !ok {
		return nil, database.ErrOpNotSupported
	}
	occupied, err := inspector.HasAny(familyViewTable)
	if err != nil || occupied {
		return nil, errors.Join(ErrView, err)
	}
	tx := new(database.Tx)
	if err := logstore.AddLayoutInitialization(ctx, tx, store, config.layout(), [][]byte{noSQLViewTable}); err != nil {
		return nil, err
	}
	if err := AddInitialNoSQLViewState(tx, config.FirstOrigin); err != nil {
		return nil, err
	}
	tx.Cmp(familyViewTable, familyViewIdentityKey, nil)
	tx.Set(familyViewTable, familyViewIdentityKey, identity)
	allowed := make(map[string]bool, len(shared))
	for _, table := range shared {
		allowed[string(table)] = true
	}
	caller := make([]*database.TxEntry, 0, len(publication.Operations))
	for _, op := range publication.Operations {
		if op == nil || !allowed[string(op.Bucket)] {
			return nil, ErrView
		}
		copy := *op
		caller = append(caller, &copy)
	}
	tx.Operations = append(caller, tx.Operations...)
	sharedTables := append([][]byte{logstore.LayoutTable(), familyViewTable}, shared...)
	scope, err := logstore.New(store, 1, [][]byte{noSQLViewTable}, sharedTables)
	if err != nil {
		return nil, err
	}
	if err := scope.UpdateContext(ctx, tx); err != nil {
		return nil, err
	}
	return OpenLocalFamilyViews(ctx, store, config)
}

// OpenLocalFamilyViews checks the persisted family and layout. It never
// repairs a missing genesis or marker, including after authority publication.
func OpenLocalFamilyViews(ctx context.Context, store database.DB, config FamilyViewConfig) (*NoSQLFamilyViews, error) {
	return openFamilyViews(ctx, store, config, false)
}

// OpenFencedFamilyViews selects receipt-bound signatures on the independent
// nosql view. It does not initialize a journal or migrate an existing record.
func OpenFencedFamilyViews(ctx context.Context, store database.DB, config FamilyViewConfig) (*NoSQLFamilyViews, error) {
	return openFamilyViews(ctx, store, config, true)
}

func openFamilyViews(ctx context.Context, store database.DB, config FamilyViewConfig, fenced bool) (*NoSQLFamilyViews, error) {
	if ctx == nil || nilNoSQLViewStore(store) {
		return nil, ErrView
	}
	if _, err := config.identity(); err != nil {
		return nil, err
	}
	f := &NoSQLFamilyViews{store: store, config: config, fenced: fenced}
	if _, err := f.scope(ctx, 1); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *NoSQLFamilyViews) scope(ctx context.Context, number uint16) (*logstore.DB, error) {
	if ctx == nil || f == nil || nilNoSQLViewStore(f.store) {
		return nil, ErrView
	}
	scope, err := logstore.Open(ctx, f.store, f.config.layout(), number,
		[][]byte{noSQLViewTable}, [][]byte{familyViewTable})
	if err != nil {
		return nil, err
	}
	expected, err := f.config.identity()
	if err != nil {
		return nil, err
	}
	actual, err := scope.GetBoundedContext(ctx, familyViewTable, familyViewIdentityKey, len(expected))
	if err != nil || !bytes.Equal(expected, actual) {
		return nil, errors.Join(ErrView, err)
	}
	return scope, nil
}

// Empty verifies a prepared genesis without creating it. Authority rotation
// calls this immediately before its own transaction. An advanced, partial or
// foreign view is refused; missing records are not an empty view.
func (f *NoSQLFamilyViews) Empty(ctx context.Context, number uint16) error {
	scope, err := f.scope(ctx, number)
	if err != nil {
		return err
	}
	if err := EmptyNoSQLViewReady(scope, f.config.origin(number)); err != nil {
		return err
	}
	return ctx.Err()
}

// CheckBinding checks the expected authority binding against both the open
// selector and its durable metadata. It grants no authority over the store.
func (f *NoSQLFamilyViews) CheckBinding(ctx context.Context, expected FamilyViewConfig) error {
	if f == nil || f.config != expected {
		return ErrView
	}
	_, err := f.scope(ctx, 1)
	return err
}

// Head verifies the durable signing head using only the pinned public key.
// A pending signature is not a completed predecessor for authority rotation.
func (f *NoSQLFamilyViews) Head(ctx context.Context, number uint16, public *mldsa.PublicKey) (checkpoint.State, error) {
	scope, err := f.scope(ctx, number)
	if err != nil {
		return checkpoint.State{}, err
	}
	if public == nil || sha256.Sum256(public.Bytes()) != f.config.CAPublicHash {
		return checkpoint.State{}, ErrView
	}
	origin := f.config.origin(number)
	originRaw, err := scope.GetBoundedContext(ctx, noSQLViewTable, viewOrigin, 255)
	if err != nil || !bytes.Equal(originRaw, []byte(origin)) {
		return checkpoint.State{}, errors.Join(ErrView, err)
	}
	view := &NoSQLView{
		db: scope, origin: origin,
		signer: &Signer{name: strings.TrimSuffix(f.config.FirstOrigin, ".0.1"), public: public},
	}
	state, _, found, err := view.LatestSignature()
	if err != nil || state.Size != 0 && !found {
		return checkpoint.State{}, errors.Join(ErrView, err)
	}
	check, pending, err := view.State()
	if err != nil || pending || check != state {
		return checkpoint.State{}, errors.Join(ErrView, err)
	}
	return state, ctx.Err()
}

// PrepareGenesis prepares only a next empty view. It accepts an exact orphan
// genesis from a failed authority publication but never an advanced view.
// The predecessor must have reached capacity with no pending signing intent.
// This operation cannot append a certificate or advance the authority catalog.
// No failed transaction or signing operation is repeated here.
func (f *NoSQLFamilyViews) PrepareGenesis(ctx context.Context, number uint16) error {
	scope, err := f.scope(ctx, number)
	if err != nil {
		return err
	}
	if number == 1 {
		return f.Empty(ctx, number)
	}
	prior, err := f.scope(ctx, number-1)
	if err != nil {
		return err
	}
	view := &NoSQLView{db: prior, origin: f.config.origin(number - 1)}
	state, pending, err := view.State()
	if err != nil || pending || state.Size != f.config.Capacity {
		return errors.Join(ErrView, err)
	}
	// Absence must cover the whole namespace, not just one marker key.
	rows, err := scope.ListPageContext(ctx, noSQLViewTable, nil, 3, 255)
	if err != nil {
		return err
	}
	if len(rows) != 0 {
		return f.Empty(ctx, number)
	}
	previous := new(database.Tx)
	previous.Cmp(noSQLViewTable, viewOrigin, []byte(view.origin))
	previous.Cmp(noSQLViewTable, viewCurrent, encodeState(state))
	previous.Cmp(noSQLViewTable, viewPending, nil)
	next := new(database.Tx)
	if err := AddInitialNoSQLViewState(next, f.config.origin(number)); err != nil {
		return err
	}
	identity, err := f.config.identity()
	if err != nil {
		return err
	}
	next.Cmp(familyViewTable, familyViewIdentityKey, identity)
	return logstore.UpdateTogether(ctx,
		logstore.ScopedUpdate{Scope: prior, Transaction: previous},
		logstore.ScopedUpdate{Scope: scope, Transaction: next})
}

// View binds an existing view to the unchanged CA key and to the caller's
// guard for this exact log. Selecting a view never initializes it. The caller
// must keep one runtime view per active journal while checkpoint work runs.
func (f *NoSQLFamilyViews) View(ctx context.Context, number uint16, signer *Signer, guard GuardReader) (*NoSQLView, error) {
	if f == nil || f.fenced {
		return nil, ErrView
	}
	return f.selectedView(ctx, number, signer, guard, nil)
}

// FencedView binds an existing journal to its exact private v2 guard.
func (f *NoSQLFamilyViews) FencedView(ctx context.Context, number uint16, signer *Signer, guard FencedGuardReader) (*NoSQLView, error) {
	if f == nil || !f.fenced {
		return nil, ErrView
	}
	return f.selectedView(ctx, number, signer, nil, guard)
}

func (f *NoSQLFamilyViews) selectedView(ctx context.Context, number uint16, signer *Signer, local GuardReader, fenced FencedGuardReader) (*NoSQLView, error) {
	scope, err := f.scope(ctx, number)
	if err != nil {
		return nil, err
	}
	if signer == nil || signer.public == nil || sha256.Sum256(signer.Public().Bytes()) != f.config.CAPublicHash ||
		signer.name != strings.TrimSuffix(f.config.FirstOrigin, ".0.1") {
		return nil, ErrView
	}
	if f.fenced {
		return OpenNoSQLView(scope, f.config.origin(number), signer, fenced)
	}
	return OpenLocalNoSQLView(scope, f.config.origin(number), signer, local)
}
