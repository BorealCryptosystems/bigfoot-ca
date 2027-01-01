// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

var classicFinalizationBarrierKey = []byte("state")

const classicBarrierRecordLimit = 512
const classicOwnerRecordLimit = 512

type classicSQLBarrier struct {
	Version         int      `json:"version"`
	Mode            string   `json:"mode"`
	Generation      uint64   `json:"generation"`
	OwnerCount      uint32   `json:"ownerCount"`
	MaintenanceHash [32]byte `json:"maintenanceHash"`
}

type classicSQLOwner struct {
	Version    int      `json:"version"`
	ID         string   `json:"id"`
	Label      string   `json:"label"`
	Generation uint64   `json:"generation"`
	TokenHash  [32]byte `json:"tokenHash"`
}

type ClassicSQLFinalizerOwner = acme.ClassicSQLFinalizerOwner

// ClassicSQLMaintenance is an operator-command capability. A lost response
// never clears the durable maintenance mode automatically.
type ClassicSQLMaintenance struct {
	Generation uint64
	Nonce      [32]byte
}

func canonicalClassicSQLRecord(raw []byte, value any) error {
	if len(raw) == 0 || json.Unmarshal(raw, value) != nil {
		return errors.New("classic SQL state is malformed")
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errors.New("classic SQL state is noncanonical")
	}
	return nil
}

func (db *DB) readClassicSQLState() (classicSQLBarrier, []byte, error) {
	var state classicSQLBarrier
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return state, nil, errors.New("classic SQL bounded reads are unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, classicBarrierRecordLimit)
	if err != nil {
		return state, nil, fmt.Errorf("classic SQL barrier is unavailable: %w", err)
	}
	if err := canonicalClassicSQLRecord(raw, &state); err != nil ||
		state.Version != 1 || state.Generation == 0 ||
		state.Mode != "normal" && state.Mode != "maintenance" ||
		state.Mode == "normal" && state.MaintenanceHash != [32]byte{} ||
		state.Mode == "maintenance" &&
			(state.OwnerCount != 0 || state.MaintenanceHash == [32]byte{}) {
		return classicSQLBarrier{}, nil, errors.New("classic SQL barrier is invalid")
	}
	return state, raw, nil
}

func (db *DB) readClassicSQLOwner(id string) (classicSQLOwner, []byte, error) {
	var owner classicSQLOwner
	getter, ok := db.db.(boundedPointGetter)
	if !ok {
		return owner, nil, errors.New("classic SQL bounded reads are unavailable")
	}
	raw, err := getter.GetBounded(classicFinalizationOwnerTable,
		[]byte(id), classicOwnerRecordLimit)
	if err != nil {
		return owner, nil, fmt.Errorf("classic SQL owner is unavailable: %w", err)
	}
	if err := canonicalClassicSQLRecord(raw, &owner); err != nil ||
		owner.Version != 1 || owner.ID != id ||
		!validClassicSQLOwnerLabel(owner.Label) || owner.Generation == 0 ||
		owner.TokenHash == [32]byte{} {
		return classicSQLOwner{}, nil, errors.New("classic SQL owner is invalid")
	}
	return owner, raw, nil
}

func validClassicSQLContext(db *DB, ctx context.Context) bool {
	return db != nil && db.db != nil && db.sqlShared && ctx != nil &&
		ctx.Err() == nil
}

func validClassicSQLOwnerLabel(label string) bool {
	if len(label) == 0 || len(label) > 128 {
		return false
	}
	for _, char := range label {
		valid := char >= 'a' && char <= 'z' ||
			char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9' ||
			char == '-' || char == '_' || char == '.'
		if !valid {
			return false
		}
	}
	return true
}

// AppendInitialClassicSQLBarrier publishes the finalizer state in the same
// transaction as the empty SQL schema. Never recreate it on service startup.
func AppendInitialClassicSQLBarrier(tx *database.Tx) error {
	if tx == nil {
		return errors.New("empty SQL transaction is absent")
	}
	encoded, err := json.Marshal(classicSQLBarrier{Version: 1, Mode: "normal", Generation: 1})
	if err != nil {
		return err
	}
	tx.Cmp(classicFinalizationBarrierTable, classicFinalizationBarrierKey, nil)
	tx.Set(classicFinalizationBarrierTable, classicFinalizationBarrierKey, encoded)
	return nil
}

// CheckInitialClassicSQLBarrier verifies the initial, unowned generation
// before the initializer releases the excluded runtime principal.
func CheckInitialClassicSQLBarrier(ctx context.Context, reader interface {
	GetBounded(context.Context, []byte, []byte, int) ([]byte, error)
}) error {
	data, err := reader.GetBounded(ctx, classicFinalizationBarrierTable, classicFinalizationBarrierKey, classicBarrierRecordLimit)
	var state classicSQLBarrier
	if err != nil || canonicalClassicSQLRecord(data, &state) != nil || state != (classicSQLBarrier{Version: 1, Mode: "normal", Generation: 1}) {
		return errors.New("initial SQL finalizer barrier is absent or inconsistent")
	}
	return nil
}

// InitializeClassicSQLBarrier is an offline schema migration step. The role
// marker must be changed only after all F4 tables and this singleton exist.
func (db *DB) InitializeClassicSQLBarrier(ctx context.Context) error {
	if !validClassicSQLContext(db, ctx) {
		return errors.New("classic SQL barrier initialization is unavailable")
	}
	if service, ok := db.db.(interface{ SQLSchemaValidationOnly() bool }); ok && service.SQLSchemaValidationOnly() {
		return errors.New("classic SQL barrier requires offline initialization")
	}
	state := classicSQLBarrier{Version: 1, Mode: "normal", Generation: 1}
	tx := new(database.Tx)
	if err := AppendInitialClassicSQLBarrier(tx); err != nil {
		return err
	}
	if err := db.db.Update(tx); err != nil {
		// A lost commit response is resolved by reading the exact canonical
		// singleton. A different record never counts as this migration.
		current, _, readErr := db.readClassicSQLState()
		if readErr == nil && current == state {
			return nil
		}
		return fmt.Errorf("classic SQL barrier initialization is uncertain: %w", err)
	}
	return nil
}

// CheckClassicSQLBarrier refuses service until the migration is complete.
func (db *DB) CheckClassicSQLBarrier(ctx context.Context) error {
	if !validClassicSQLContext(db, ctx) {
		return errors.New("classic SQL barrier check is unavailable")
	}
	_, _, err := db.readClassicSQLState()
	return err
}

// RegisterClassicSQLFinalizer records one CA process before its listener or
// signer can accept work. A failure leaves startup closed, including when a
// commit may have succeeded but its response was lost.
func (db *DB) RegisterClassicSQLFinalizer(ctx context.Context,
	label string,
) (ClassicSQLFinalizerOwner, error) {
	var token ClassicSQLFinalizerOwner
	if !validClassicSQLContext(db, ctx) ||
		!validClassicSQLOwnerLabel(label) {
		return token, errors.New("invalid classic SQL owner registration")
	}
	state, prior, err := db.readClassicSQLState()
	if err != nil || state.Mode != "normal" ||
		state.Generation == math.MaxUint64 ||
		state.OwnerCount == math.MaxUint32 {
		return token, errors.New("classic SQL owner registration is blocked")
	}
	id, err := randID()
	if err != nil {
		return token, err
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return token, err
	}
	if nonce == [32]byte{} {
		return token, errors.New("classic SQL owner entropy is invalid")
	}
	owner := classicSQLOwner{
		Version: 1, ID: id, Label: label,
		Generation: state.Generation + 1,
		TokenHash:  sha256.Sum256(nonce[:]),
	}
	ownerRaw, err := json.Marshal(owner)
	if err != nil {
		return token, err
	}
	state.Generation++
	state.OwnerCount++
	next, err := json.Marshal(state)
	if err != nil {
		return token, err
	}
	tx := new(database.Tx)
	tx.Cmp(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, prior)
	tx.Cmp(classicFinalizationOwnerTable, []byte(id), nil)
	tx.Set(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, next)
	tx.Set(classicFinalizationOwnerTable, []byte(id), ownerRaw)
	if err := db.db.Update(tx); err != nil {
		return token, fmt.Errorf("classic SQL owner registration is uncertain: %w", err)
	}
	return ClassicSQLFinalizerOwner{
		ID: id, Generation: owner.Generation, Nonce: nonce,
	}, nil
}

func (db *DB) checkedClassicSQLOwner(token ClassicSQLFinalizerOwner) (
	classicSQLOwner, []byte, error,
) {
	if len(token.ID) != idLen || token.Generation == 0 ||
		token.Nonce == [32]byte{} {
		return classicSQLOwner{}, nil, errors.New("invalid classic SQL owner capability")
	}
	owner, raw, err := db.readClassicSQLOwner(token.ID)
	if err != nil || owner.Generation != token.Generation ||
		owner.TokenHash != sha256.Sum256(token.Nonce[:]) {
		return classicSQLOwner{}, nil, errors.New("classic SQL owner capability changed")
	}
	return owner, raw, nil
}

// ReloadClassicSQLFinalizer rotates a CA process capability before a new
// configuration is activated. The caller must have drained earlier signing
// work before discarding the previous capability.
func (db *DB) ReloadClassicSQLFinalizer(ctx context.Context,
	token ClassicSQLFinalizerOwner,
) (ClassicSQLFinalizerOwner, error) {
	if !validClassicSQLContext(db, ctx) {
		return ClassicSQLFinalizerOwner{}, errors.New("classic SQL reload is unavailable")
	}
	state, prior, err := db.readClassicSQLState()
	if err != nil || state.Mode != "normal" ||
		state.Generation == math.MaxUint64 || state.OwnerCount == 0 {
		return ClassicSQLFinalizerOwner{}, errors.New("classic SQL reload is blocked")
	}
	owner, oldOwner, err := db.checkedClassicSQLOwner(token)
	if err != nil {
		return ClassicSQLFinalizerOwner{}, err
	}
	var nextNonce [32]byte
	if _, err := rand.Read(nextNonce[:]); err != nil {
		return ClassicSQLFinalizerOwner{}, err
	}
	if nextNonce == [32]byte{} || nextNonce == token.Nonce {
		return ClassicSQLFinalizerOwner{},
			errors.New("classic SQL reload entropy is invalid")
	}
	state.Generation++
	owner.Generation = state.Generation
	owner.TokenHash = sha256.Sum256(nextNonce[:])
	next, err := json.Marshal(state)
	if err != nil {
		return ClassicSQLFinalizerOwner{}, err
	}
	newOwner, err := json.Marshal(owner)
	if err != nil {
		return ClassicSQLFinalizerOwner{}, err
	}
	tx := new(database.Tx)
	tx.Cmp(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, prior)
	tx.Cmp(classicFinalizationOwnerTable, []byte(owner.ID), oldOwner)
	tx.Set(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, next)
	tx.Set(classicFinalizationOwnerTable, []byte(owner.ID), newOwner)
	if err := db.db.Update(tx); err != nil {
		return ClassicSQLFinalizerOwner{},
			fmt.Errorf("classic SQL reload outcome is uncertain: %w", err)
	}
	return ClassicSQLFinalizerOwner{
		ID: owner.ID, Generation: owner.Generation, Nonce: nextNonce,
	}, nil
}

// UnregisterClassicSQLFinalizer is called only after every signing operation
// on this process has completed. A crash leaves the owner present.
func (db *DB) UnregisterClassicSQLFinalizer(ctx context.Context,
	token ClassicSQLFinalizerOwner,
) error {
	if !validClassicSQLContext(db, ctx) {
		return errors.New("classic SQL owner retirement is unavailable")
	}
	state, prior, err := db.readClassicSQLState()
	// After a transport interruption the first bounded read can encounter a
	// closed pooled connection. Refresh only this precondition, before any
	// write. Never resubmit an uncertain retirement transaction.
	if (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		state, prior, err = db.readClassicSQLState()
	}
	if err != nil || ctx.Err() != nil || state.Mode != "normal" ||
		state.Generation == math.MaxUint64 || state.OwnerCount == 0 {
		return errors.New("classic SQL owner retirement is blocked")
	}
	owner, oldOwner, err := db.checkedClassicSQLOwner(token)
	if err != nil {
		return err
	}
	state.Generation++
	state.OwnerCount--
	next, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, prior)
	tx.Cmp(classicFinalizationOwnerTable, []byte(owner.ID), oldOwner)
	tx.Set(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, next)
	tx.Del(classicFinalizationOwnerTable, []byte(owner.ID))
	if err := db.db.Update(tx); err != nil {
		return fmt.Errorf("classic SQL owner retirement is uncertain: %w", err)
	}
	return nil
}

// acquireClassicSQLMaintenance is the storage half of an offline operator
// operation. Its caller must first obtain positive evidence that every CA
// process and native signer sharing this SQL store has stopped. The database
// alone cannot establish that fact from an empty owner table.
func (db *DB) acquireClassicSQLMaintenance(ctx context.Context) (
	ClassicSQLMaintenance, error,
) {
	var token ClassicSQLMaintenance
	if !validClassicSQLContext(db, ctx) {
		return token, errors.New("classic SQL maintenance is unavailable")
	}
	state, prior, err := db.readClassicSQLState()
	if err != nil || state.Mode != "normal" || state.OwnerCount != 0 ||
		state.Generation == math.MaxUint64 {
		return token, errors.New("classic SQL maintenance is blocked")
	}
	pager, ok := db.db.(boundedStorePager)
	if !ok {
		return token, errors.New("classic SQL owner inventory is unavailable")
	}
	owners, err := pager.ListPage(classicFinalizationOwnerTable, nil,
		1, classicOwnerRecordLimit)
	if err != nil || len(owners) != 0 {
		return token, errors.New("classic SQL owner inventory differs from barrier")
	}
	if _, err := rand.Read(token.Nonce[:]); err != nil {
		return ClassicSQLMaintenance{}, err
	}
	if token.Nonce == [32]byte{} {
		return ClassicSQLMaintenance{},
			errors.New("classic SQL maintenance entropy is invalid")
	}
	state.Generation++
	state.Mode = "maintenance"
	state.MaintenanceHash = sha256.Sum256(token.Nonce[:])
	token.Generation = state.Generation
	next, err := json.Marshal(state)
	if err != nil {
		return ClassicSQLMaintenance{}, err
	}
	tx := new(database.Tx)
	tx.Cmp(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, prior)
	tx.Set(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, next)
	if err := db.db.Update(tx); err != nil {
		return ClassicSQLMaintenance{},
			fmt.Errorf("classic SQL maintenance acquisition is uncertain: %w", err)
	}
	return token, nil
}

// releaseClassicSQLMaintenance requires an exact durable record previously
// checked by the operator command. A lost commit response keeps the caller in
// an uncertain state until the singleton and that record are reread.
func (db *DB) releaseClassicSQLMaintenance(ctx context.Context,
	token ClassicSQLMaintenance, checkedTable, checkedKey,
	checkedValue []byte,
) error {
	if !validClassicSQLContext(db, ctx) || token.Generation == 0 ||
		token.Nonce == [32]byte{} || len(checkedTable) == 0 ||
		len(checkedKey) == 0 || len(checkedValue) == 0 {
		return errors.New("invalid classic SQL maintenance release")
	}
	state, prior, err := db.readClassicSQLState()
	if err != nil || state.Mode != "maintenance" ||
		state.Generation != token.Generation ||
		state.MaintenanceHash != sha256.Sum256(token.Nonce[:]) ||
		state.Generation == math.MaxUint64 {
		return errors.New("classic SQL maintenance capability changed")
	}
	state.Generation++
	state.Mode = "normal"
	state.MaintenanceHash = [32]byte{}
	next, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, prior)
	tx.Cmp(checkedTable, checkedKey, checkedValue)
	tx.Set(classicFinalizationBarrierTable,
		classicFinalizationBarrierKey, next)
	if err := db.db.Update(tx); err != nil {
		return fmt.Errorf("classic SQL maintenance release is uncertain: %w", err)
	}
	return nil
}
