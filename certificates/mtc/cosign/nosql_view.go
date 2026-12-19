// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"sync"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var noSQLViewTable = []byte("bigfoot_mtc_ca_view_v1")

type boundedViewDB interface {
	database.DB
	GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error)
}

// NoSQLViewTable identifies the independent CA signing-view store.
func NoSQLViewTable() []byte {
	return bytes.Clone(noSQLViewTable)
}

// AddInitialNoSQLViewState adds the empty view to an offline initialization
// transaction. The caller creates the table and verifies restoration-domain
// separation from the journal before committing it.
func AddInitialNoSQLViewState(tx *database.Tx, origin string) error {
	state := checkpoint.State{Origin: origin, Root: merkle.EmptyHash()}
	if tx == nil || state.Validate() != nil {
		return ErrView
	}
	tx.Cmp(noSQLViewTable, viewOrigin, nil)
	tx.Cmp(noSQLViewTable, viewCurrent, nil)
	tx.Set(noSQLViewTable, viewOrigin, []byte(origin))
	tx.Set(noSQLViewTable, viewCurrent, encodeState(state))
	return nil
}

// EmptyNoSQLViewReady verifies an independently initialized local view
// before the authority publishes its own durable role. It never mutates the
// store and rejects extra keys or an advanced signing head.
func EmptyNoSQLViewReady(store database.DB, origin string) error {
	reader, ok := store.(interface {
		ListPage(bucket, after []byte, limit, maxValueBytes int) (
			[]*database.Entry, error)
	})
	if !ok || (checkpoint.State{
		Origin: origin, Root: merkle.EmptyHash(),
	}).Validate() != nil {
		return ErrView
	}
	entries, err := reader.ListPage(noSQLViewTable, nil, 3, 255)
	if err != nil || len(entries) != 2 {
		return errors.Join(err, ErrView)
	}
	expected := map[string][]byte{
		string(viewOrigin): []byte(origin),
		string(viewCurrent): encodeState(checkpoint.State{
			Origin: origin, Root: merkle.EmptyHash(),
		}),
	}
	for _, entry := range entries {
		if entry == nil || !bytes.Equal(entry.Value,
			expected[string(entry.Key)]) ||
			expected[string(entry.Key)] == nil {
			return ErrView
		}
		delete(expected, string(entry.Key))
	}
	if len(expected) != 0 {
		return ErrView
	}
	return nil
}

// NoSQLView borrows an independent, preinitialized nosql store. It retains
// public statements and signatures but never owns the signer's private key.
type NoSQLView struct {
	mu         sync.Mutex
	db         boundedViewDB
	origin     string
	signer     *Signer
	guard      FencedGuardReader
	localGuard GuardReader
	fenced     bool
}

func nilNoSQLViewStore(value any) bool {
	if value == nil {
		return true
	}
	r := reflect.ValueOf(value)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface,
		reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	default:
		return false
	}
}

// OpenNoSQLView reads an existing view. It never creates a table or falls
// back to a local bbolt file when the selected driver is unavailable.
func OpenNoSQLView(store database.DB, origin string, signer *Signer,
	guard FencedGuardReader,
) (*NoSQLView, error) {
	return openNoSQLView(store, origin, signer, guard, nil, true)
}

// OpenLocalNoSQLView reads a preinitialized signing view in an independent
// store using the authority's selected embedded driver.
func OpenLocalNoSQLView(store database.DB, origin string, signer *Signer,
	guard GuardReader,
) (*NoSQLView, error) {
	return openNoSQLView(store, origin, signer, nil, guard, false)
}

func openNoSQLView(store database.DB, origin string, signer *Signer,
	guard FencedGuardReader, localGuard GuardReader, fenced bool,
) (*NoSQLView, error) {
	if nilNoSQLViewStore(store) || signer == nil ||
		(fenced && nilNoSQLViewStore(guard)) ||
		(!fenced && nilNoSQLViewStore(localGuard)) ||
		(checkpoint.State{
			Origin: origin,
			Root:   merkle.EmptyHash(),
		}).Validate() != nil {
		return nil, ErrView
	}
	bounded, ok := store.(boundedViewDB)
	if !ok {
		return nil, ErrView
	}
	view := &NoSQLView{
		db: bounded, origin: origin, signer: signer,
		guard: guard, localGuard: localGuard, fenced: fenced,
	}
	wire, found, err := view.read(viewOrigin, 255)
	if err != nil || !found || !bytes.Equal(wire, []byte(origin)) {
		return nil, errors.Join(err, ErrView)
	}
	state, _, err := view.State()
	if err != nil || state.Origin != origin {
		return nil, errors.Join(err, ErrView)
	}
	return view, nil
}

// Close releases no handle: the runtime owns the selected view database.
func (v *NoSQLView) Close() error {
	return nil
}

func (v *NoSQLView) LocalModeReady() bool {
	return v != nil && v.db != nil && !v.fenced &&
		v.signer != nil && v.localGuard != nil
}

func (v *NoSQLView) read(key []byte, limit int) ([]byte, bool, error) {
	if v == nil || v.db == nil || len(key) == 0 || limit <= 0 {
		return nil, false, ErrView
	}
	wire, err := v.db.GetBounded(noSQLViewTable, key, limit)
	if database.IsErrNotFound(err) {
		return nil, false, nil
	}
	if err != nil || wire == nil {
		return nil, false, errors.Join(err, ErrView)
	}
	return wire, true, nil
}

func (v *NoSQLView) current() (checkpoint.State, []byte, error) {
	wire, found, err := v.read(viewCurrent, stateSize)
	if err != nil || !found {
		return checkpoint.State{}, nil, errors.Join(err, ErrView)
	}
	state, err := decodeViewState(v.origin, wire)
	return state, wire, err
}

// State reports the durable signing head and whether an intent is pending.
// A second head read rejects a concurrent transition observed across reads.
func (v *NoSQLView) State() (checkpoint.State, bool, error) {
	state, wire, err := v.current()
	if err != nil {
		return checkpoint.State{}, false, err
	}
	pending, found, err := v.read(viewPending, pendingSize)
	if err != nil || found && len(pending) != pendingSize {
		return checkpoint.State{}, false, errors.Join(err, ErrView)
	}
	check, _, err := v.current()
	if err != nil || !bytes.Equal(wire, encodeState(check)) {
		return checkpoint.State{}, false, errors.Join(err, ErrView)
	}
	return state, found, nil
}

// LatestSignature reads the exact signed checkpoint and verifies it against
// this view's configured public key.
func (v *NoSQLView) LatestSignature() (
	checkpoint.State, Signature, bool, error,
) {
	if v == nil || v.db == nil || v.signer == nil {
		return checkpoint.State{}, Signature{}, false, ErrView
	}
	state, _, err := v.State()
	if err != nil {
		return checkpoint.State{}, Signature{}, false, err
	}
	if state.Size == 0 {
		return state, Signature{}, false, nil
	}
	id, found, err := v.read(viewLatestID, 32)
	if err != nil || !found || len(id) != 32 {
		return checkpoint.State{}, Signature{}, false,
			errors.Join(err, ErrView)
	}
	wire, found, err := v.read(viewSignature, 8+2420)
	if err != nil || !found || len(wire) != 8+2420 {
		return checkpoint.State{}, Signature{}, false,
			errors.Join(err, ErrView)
	}
	check, _, err := v.State()
	if err != nil || check != state {
		return checkpoint.State{}, Signature{}, false,
			errors.Join(err, ErrView)
	}
	signature := Signature{
		Name:      v.signer.name,
		Timestamp: binary.BigEndian.Uint64(wire[:8]),
		Bytes:     bytes.Clone(wire[8:]),
	}
	if Verify(v.signer.public, signature, v.origin,
		0, state.Size, state.Root) != nil {
		return checkpoint.State{}, Signature{}, false, ErrView
	}
	return state, signature, true, nil
}

func (v *NoSQLView) FencedPublicKeyBytes() []byte {
	if v == nil || v.signer == nil || v.signer.public == nil {
		return nil
	}
	return bytes.Clone(v.signer.public.Bytes())
}

// FencedSignature returns only the exact completed candidate.
func (v *NoSQLView) FencedSignature(id [32]byte,
	candidate checkpoint.Candidate,
) (Signature, error) {
	if v == nil || candidate.Origin != v.origin ||
		!validPreparedCandidate(id, candidate) {
		return Signature{}, ErrView
	}
	state, signature, found, err := v.LatestSignature()
	if err != nil || !found || state != candidate.State {
		return Signature{}, errors.Join(err, ErrView)
	}
	_, pending, err := v.State()
	if err != nil || pending {
		return Signature{}, errors.Join(err, ErrView)
	}
	storedID, hasID, err := v.read(viewLatestID, 32)
	if err != nil || !hasID || !bytes.Equal(storedID, id[:]) {
		return Signature{}, errors.Join(err, ErrView)
	}
	check, pending, err := v.State()
	if err != nil || check != candidate.State || pending {
		return Signature{}, errors.Join(err, ErrView)
	}
	return signature, nil
}
