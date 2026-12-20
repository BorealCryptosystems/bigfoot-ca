// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/smallstep/nosql/database"
)

const MTCSQLActiveEffectKey = "mtc-sql-active-effect-v2"

const MaxMTCSQLEffectRowBytes = 32 << 10
const maxMTCSQLEffectResultBytes = 16 << 10

var ErrMTCSQLEffectUncertain = errors.New("MTC SQL effect result is uncertain")
var ErrMTCSQLEffectConflict = errors.New("MTC SQL effect conflicts with durable state")

type mtcSQLActiveEffect struct {
	Version int          `json:"version"`
	Claim   effect.Claim `json:"claim"`
}

type mtcSQLEffectRecord struct {
	Version int          `json:"version"`
	Claim   effect.Claim `json:"claim"`
	Phase   string       `json:"phase"`
	Result  []byte       `json:"result,omitempty"`
}

func mtcSQLEffectKey(id [32]byte) []byte {
	key := make([]byte, 0, len("mtc-sql-effect-v2:")+64)
	key = append(key, "mtc-sql-effect-v2:"...)
	return hex.AppendEncode(key, id[:])
}

func marshalMTCSQLEffect(value any) ([]byte, error) {
	wire, err := json.Marshal(value)
	if err != nil || len(wire) == 0 || len(wire) > MaxMTCSQLEffectRowBytes {
		return nil, ErrMTCSQLEffectConflict
	}
	return wire, nil
}

func readMTCSQLEffectRow(db *DB, bucket, key []byte) ([]byte, error) {
	wire, err := db.GetBounded(bucket, key, MaxMTCSQLEffectRowBytes)
	if database.IsErrNotFound(err) {
		return nil, nil
	}
	return wire, err
}

// AssertNoActiveMTCSQLEffect checks the owner's bounded durable effect marker
// before the MTC runtime can declare its initial reconciliation complete.
// It grants no claim and must be called while the runtime is quiescent.
func (db *DB) AssertNoActiveMTCSQLEffect(bucket []byte) error {
	if db == nil || db.DB == nil || !db.SQLSchemaValidationOnly() ||
		len(bucket) == 0 || len(bucket) > 255 {
		return effect.ErrInvalid
	}
	fence := db.authorityFence.Load()
	if fence == nil || !bytes.Equal(fence.bucket, bucket) {
		return ErrMTCSQLEffectConflict
	}
	if err := fence.lease.Health(); err != nil {
		return errors.Join(err, ErrMTCSQLEffectUncertain)
	}
	active, err := readMTCSQLEffectRow(db, bucket,
		[]byte(MTCSQLActiveEffectKey))
	if err != nil {
		return errors.Join(err, ErrMTCSQLEffectUncertain)
	}
	if len(active) != 0 {
		if _, err := parseMTCSQLActive(active); err != nil {
			return err
		}
		return ErrMTCSQLEffectUncertain
	}
	if err := fence.lease.Health(); err != nil {
		return errors.Join(err, ErrMTCSQLEffectUncertain)
	}
	return nil
}

func parseMTCSQLActive(wire []byte) (mtcSQLActiveEffect, error) {
	var active mtcSQLActiveEffect
	if len(wire) == 0 || json.Unmarshal(wire, &active) != nil ||
		active.Version != 2 || !active.Claim.Valid() {
		return mtcSQLActiveEffect{}, ErrMTCSQLEffectConflict
	}
	canonical, err := marshalMTCSQLEffect(active)
	if err != nil || !bytes.Equal(canonical, wire) {
		return mtcSQLActiveEffect{}, ErrMTCSQLEffectConflict
	}
	return active, nil
}

func parseMTCSQLEffect(wire []byte) (mtcSQLEffectRecord, error) {
	var record mtcSQLEffectRecord
	if len(wire) == 0 || json.Unmarshal(wire, &record) != nil ||
		record.Version != 2 || !record.Claim.Valid() ||
		record.Phase != "claimed" && record.Phase != "complete" ||
		len(record.Result) > maxMTCSQLEffectResultBytes ||
		record.Phase == "claimed" && len(record.Result) != 0 ||
		record.Phase == "complete" && len(record.Result) == 0 {
		return mtcSQLEffectRecord{}, ErrMTCSQLEffectConflict
	}
	canonical, err := marshalMTCSQLEffect(record)
	if err != nil || !bytes.Equal(canonical, wire) {
		return mtcSQLEffectRecord{}, ErrMTCSQLEffectConflict
	}
	return record, nil
}

// ClaimMTCSQLEffect is the only path that grants a new MTC SQL effect. Its
// mutation is executed on the pinned connection holding the SQL advisory
// lock, and the owner generation is compared in the same transaction.
// A failed or uncertain claim never authorizes the caller to run an effect.
// An exact readback after a lost COMMIT is still uncertain to the caller:
// the row may have been claimed by an earlier invocation that already ran
// the effect, so readback cannot make a second invocation safe.
func (db *DB) ClaimMTCSQLEffect(bucket []byte,
	claim effect.Claim,
) error {
	if claim.Kind == effect.PublicCARefreshKind ||
		claim.Kind == effect.PublicMirrorRefreshKind ||
		claim.Kind == cosign.SubtreeSignEffectKind ||
		claim.Kind == mirror.SubtreeEffectKind ||
		claim.Kind == ledger.SaveCompletedEffectKind {
		return effect.ErrInvalid
	}
	return db.claimMTCSQLEffect(bucket, claim, nil, time.Time{}, nil)
}

// ClaimMTCSQLEffectWithGuard binds a new signature effect to ACME comparisons
// and one durable engagement written in the same fenced transaction.
// The guard contains comparisons and exactly one absent-key engagement write.
// All comparisons acquire SQL locks before server time is checked and before
// any write occurs.
// An uncertain commit never grants permission to invoke the signer again.
func (db *DB) ClaimMTCSQLEffectWithGuard(bucket []byte,
	claim effect.Claim, guard *database.Tx, deadline time.Time,
) error {
	if deadline.IsZero() ||
		claim.Kind != cosign.SubtreeSignEffectKind &&
			claim.Kind != mirror.SubtreeEffectKind &&
			claim.Kind != ledger.SaveCompletedEffectKind {
		return effect.ErrInvalid
	}
	if err := validateMTCSQLEffectGuard(guard); err != nil {
		return err
	}
	return db.claimMTCSQLEffect(bucket, claim, guard, deadline, nil)
}

// ClaimMTCSQLEffectHistoricalWithGuard records only an already authorized
// local certificate persistence effect after expiry or account deactivation.
// The caller compares exact earlier CA and Mirror engagement records and the
// order state in guard; no new signature kind can use this path.
func (db *DB) ClaimMTCSQLEffectHistoricalWithGuard(bucket []byte,
	claim effect.Claim, guard *database.Tx,
	caClaim, mirrorClaim effect.Claim,
	caResultHash, mirrorResultHash [32]byte,
) error {
	if db == nil || db.DB == nil || len(bucket) == 0 || len(bucket) > 255 ||
		!claim.Valid() || claim.Kind != ledger.SaveCompletedEffectKind ||
		!caClaim.Valid() || !mirrorClaim.Valid() ||
		caClaim.Kind != cosign.SubtreeSignEffectKind ||
		mirrorClaim.Kind != mirror.SubtreeEffectKind ||
		caClaim.ID == mirrorClaim.ID ||
		caResultHash == [32]byte{} ||
		mirrorResultHash == [32]byte{} {
		return effect.ErrInvalid
	}
	if err := validateMTCSQLEffectGuard(guard); err != nil {
		return err
	}
	proofs := new(database.Tx)
	for _, signed := range []struct {
		claim effect.Claim
		hash  [32]byte
	}{
		{caClaim, caResultHash},
		{mirrorClaim, mirrorResultHash},
	} {
		key := mtcSQLEffectKey(signed.claim.ID)
		wire, err := readMTCSQLEffectRow(db, bucket, key)
		if err != nil {
			return err
		}
		record, err := parseMTCSQLEffect(wire)
		if err != nil || record.Phase != "complete" ||
			record.Claim != signed.claim ||
			sha256.Sum256(record.Result) != signed.hash {
			return ErrMTCSQLEffectConflict
		}
		proofs.Cmp(bucket, key, wire)
	}
	return db.claimMTCSQLEffect(bucket, claim, guard, time.Time{},
		proofs.Operations)
}

func validateMTCSQLEffectGuard(guard *database.Tx) error {
	if guard == nil || len(guard.Operations) == 0 ||
		len(guard.Operations) > 256 {
		return effect.ErrInvalid
	}
	comparisons := 0
	writes := 0
	type guardedKey struct {
		bucket string
		key    string
	}
	compared := make(map[guardedKey][]byte, len(guard.Operations))
	var engagement guardedKey
	for _, operation := range guard.Operations {
		if operation == nil || len(operation.Bucket) == 0 ||
			len(operation.Key) == 0 {
			return effect.ErrInvalid
		}
		switch operation.Cmd {
		case database.CmpOrRollback:
			key := guardedKey{string(operation.Bucket), string(operation.Key)}
			if _, duplicate := compared[key]; duplicate {
				return effect.ErrInvalid
			}
			comparisons++
			compared[key] = operation.Value
		case database.Set:
			if len(operation.Value) == 0 {
				return effect.ErrInvalid
			}
			writes++
			engagement = guardedKey{string(operation.Bucket), string(operation.Key)}
		default:
			return effect.ErrInvalid
		}
	}
	old, comparedEngagement := compared[engagement]
	if comparisons < 3 || writes != 1 ||
		!comparedEngagement || old != nil {
		return effect.ErrInvalid
	}
	return nil
}

func (db *DB) claimMTCSQLEffect(bucket []byte,
	claim effect.Claim, guard *database.Tx, deadline time.Time,
	historical []*database.TxEntry,
) error {
	if db == nil || db.DB == nil || !db.SQLSchemaValidationOnly() ||
		len(bucket) == 0 || len(bucket) > 255 || !claim.Valid() {
		return effect.ErrInvalid
	}
	fence := db.authorityFence.Load()
	if fence == nil || !bytes.Equal(bucket, fence.bucket) {
		return ErrMTCSQLEffectConflict
	}
	var owner struct {
		Generation uint64 `json:"generation"`
	}
	if json.Unmarshal(fence.expected, &owner) != nil ||
		owner.Generation != claim.Generation {
		return ErrMTCSQLEffectConflict
	}
	activeKey := []byte(MTCSQLActiveEffectKey)
	activeWire, err := marshalMTCSQLEffect(mtcSQLActiveEffect{
		Version: 2, Claim: claim,
	})
	if err != nil {
		return err
	}
	key := mtcSQLEffectKey(claim.ID)
	claimedWire, err := marshalMTCSQLEffect(mtcSQLEffectRecord{
		Version: 2, Claim: claim, Phase: "claimed",
	})
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	if guard != nil {
		for _, operation := range guard.Operations {
			if operation.Cmd == database.CmpOrRollback {
				if bytes.Equal(operation.Bucket, bucket) {
					return effect.ErrInvalid
				}
				tx.Operations = append(tx.Operations, operation)
			}
		}
	}
	for _, operation := range historical {
		if operation == nil || operation.Cmd != database.CmpOrRollback ||
			!bytes.Equal(operation.Bucket, bucket) {
			return effect.ErrInvalid
		}
		tx.Operations = append(tx.Operations, operation)
	}
	tx.Cmp(bucket, activeKey, nil)
	tx.Cmp(bucket, key, nil)
	if guard != nil {
		if !deadline.IsZero() {
			tx.AssertBeforeServerTime(deadline)
		}
		for _, operation := range guard.Operations {
			if operation.Cmd == database.Set {
				if bytes.Equal(operation.Bucket, bucket) {
					return effect.ErrInvalid
				}
				tx.Operations = append(tx.Operations, operation)
			}
		}
	}
	tx.Set(bucket, activeKey, activeWire)
	tx.Set(bucket, key, claimedWire)
	updateErr := db.Update(tx)
	currentActive, activeErr := readMTCSQLEffectRow(db, bucket, activeKey)
	currentEffect, effectErr := readMTCSQLEffectRow(db, bucket, key)
	if activeErr != nil || effectErr != nil {
		return errors.Join(updateErr, ErrMTCSQLEffectUncertain)
	}
	if bytes.Equal(currentActive, activeWire) &&
		bytes.Equal(currentEffect, claimedWire) {
		if updateErr != nil {
			return errors.Join(updateErr, ErrMTCSQLEffectUncertain)
		}
		return nil
	}
	if updateErr != nil && currentActive == nil && currentEffect == nil {
		return updateErr
	}
	return errors.Join(updateErr, ErrMTCSQLEffectConflict)
}

// MTCSQLEffectResult returns the bounded exact result identity for an effect.
// A complete historical result may be read by a later generation when its
// ID, type and digest match; a pending result remains tied to its original
// generation and may not authorize a new effect.
func (db *DB) MTCSQLEffectResult(bucket []byte,
	claim effect.Claim,
) ([]byte, bool, error) {
	if db == nil || db.DB == nil || len(bucket) == 0 ||
		len(bucket) > 255 || !claim.Valid() {
		return nil, false, effect.ErrInvalid
	}
	wire, err := readMTCSQLEffectRow(db, bucket, mtcSQLEffectKey(claim.ID))
	if err != nil {
		return nil, false, err
	}
	if wire == nil {
		return nil, false, ErrMTCSQLEffectConflict
	}
	record, err := parseMTCSQLEffect(wire)
	if err != nil || record.Claim.ID != claim.ID ||
		record.Claim.Kind != claim.Kind ||
		record.Claim.Digest != claim.Digest {
		return nil, false, ErrMTCSQLEffectConflict
	}
	if record.Phase == "claimed" {
		activeWire, err := readMTCSQLEffectRow(db, bucket,
			[]byte(MTCSQLActiveEffectKey))
		if err != nil {
			return nil, false, err
		}
		active, err := parseMTCSQLActive(activeWire)
		if err != nil || active.Claim != record.Claim ||
			record.Claim.Generation != claim.Generation {
			return nil, false, ErrMTCSQLEffectConflict
		}
		return nil, false, nil
	}
	// A completed row is immutable. Another in-flight effect may be active
	// while a caller reconciles this exact historical result; the active row
	// is still checked by any new claim or checkpoint confirmation.
	return bytes.Clone(record.Result), true, nil
}

// ReadMTCSQLCompletedEffect returns the original durable claim, including
// its owner generation, and the exact completed result. A checkpoint writer
// must recompute and verify the candidate-specific ID, kind, digest and
// result, then compare the receipt and absence of an active effect again in
// its CAS transaction. This read alone does not authorize publication or
// another effect.
func (db *DB) ReadMTCSQLCompletedEffect(bucket []byte,
	id [32]byte,
) (effect.Claim, []byte, error) {
	if db == nil || db.DB == nil || len(bucket) == 0 || len(bucket) > 255 ||
		id == [32]byte{} {
		return effect.Claim{}, nil, effect.ErrInvalid
	}
	wire, err := readMTCSQLEffectRow(db, bucket, mtcSQLEffectKey(id))
	if err != nil {
		return effect.Claim{}, nil, err
	}
	if wire == nil {
		return effect.Claim{}, nil, ErrMTCSQLEffectConflict
	}
	record, err := parseMTCSQLEffect(wire)
	if err != nil || record.Claim.ID != id {
		return effect.Claim{}, nil, ErrMTCSQLEffectConflict
	}
	if record.Phase != "complete" {
		return effect.Claim{}, nil, ErrMTCSQLEffectUncertain
	}
	return record.Claim, bytes.Clone(record.Result), nil
}

// MTCSQLEffectStatus distinguishes an absent effect from an unresolved one.
// Absence is only a read observation: a later one-shot claim must still use
// the pinned lease and compare the active marker atomically.
type MTCSQLEffectStatus struct {
	Claim    effect.Claim
	Result   []byte
	Complete bool
}

// ReadMTCSQLEffectStatus reads a bounded canonical row and its active marker.
// It grants no claim; found=false only reports absence at this read instant.
func (db *DB) ReadMTCSQLEffectStatus(bucket []byte,
	id [32]byte,
) (MTCSQLEffectStatus, bool, error) {
	if db == nil || db.DB == nil || len(bucket) == 0 || len(bucket) > 255 ||
		id == [32]byte{} {
		return MTCSQLEffectStatus{}, false, effect.ErrInvalid
	}
	wire, err := readMTCSQLEffectRow(db, bucket, mtcSQLEffectKey(id))
	if err != nil {
		return MTCSQLEffectStatus{}, false, err
	}
	if wire == nil {
		activeWire, err := readMTCSQLEffectRow(db, bucket,
			[]byte(MTCSQLActiveEffectKey))
		if err != nil {
			return MTCSQLEffectStatus{}, false, err
		}
		if activeWire != nil {
			active, err := parseMTCSQLActive(activeWire)
			if err != nil {
				return MTCSQLEffectStatus{}, false, err
			}
			if active.Claim.ID == id {
				return MTCSQLEffectStatus{}, false,
					ErrMTCSQLEffectUncertain
			}
		}
		return MTCSQLEffectStatus{}, false, nil
	}
	record, err := parseMTCSQLEffect(wire)
	if err != nil || record.Claim.ID != id {
		return MTCSQLEffectStatus{}, false, ErrMTCSQLEffectConflict
	}
	if record.Phase == "claimed" {
		activeWire, err := readMTCSQLEffectRow(db, bucket,
			[]byte(MTCSQLActiveEffectKey))
		if err != nil {
			return MTCSQLEffectStatus{}, false, err
		}
		active, err := parseMTCSQLActive(activeWire)
		if err != nil || active.Claim != record.Claim {
			return MTCSQLEffectStatus{}, false, ErrMTCSQLEffectConflict
		}
		return MTCSQLEffectStatus{Claim: record.Claim}, true, nil
	}
	activeWire, err := readMTCSQLEffectRow(db, bucket,
		[]byte(MTCSQLActiveEffectKey))
	if err != nil {
		return MTCSQLEffectStatus{}, false, err
	}
	if activeWire != nil {
		active, err := parseMTCSQLActive(activeWire)
		if err != nil || active.Claim.ID == id {
			return MTCSQLEffectStatus{}, false, ErrMTCSQLEffectConflict
		}
	}
	return MTCSQLEffectStatus{
		Claim:    record.Claim,
		Result:   bytes.Clone(record.Result),
		Complete: true,
	}, true, nil
}

// A later claim may become active immediately after this result is committed.
// The completed row is immutable and sufficient for exact readback, provided
// the active marker is absent or belongs to a different valid claim.
func completedMTCSQLEffectReadback(claim effect.Claim,
	activeWire, effectWire, completedWire []byte,
) (bool, error) {
	if !bytes.Equal(effectWire, completedWire) {
		return false, nil
	}
	if activeWire == nil {
		return true, nil
	}
	active, err := parseMTCSQLActive(activeWire)
	if err != nil || active.Claim.ID == claim.ID {
		return false, ErrMTCSQLEffectConflict
	}
	return true, nil
}

// RecordMTCSQLEffectResult records an already verified effect result. It does
// not create an effect or call a signer. The active row CAS permits this
// reconciliation after loss of the pinned lease while preventing handoff.
func (db *DB) RecordMTCSQLEffectResult(bucket []byte,
	claim effect.Claim, result []byte,
) error {
	if db == nil || db.DB == nil || !db.SQLSchemaValidationOnly() ||
		len(bucket) == 0 || len(bucket) > 255 || !claim.Valid() ||
		len(result) == 0 || len(result) > maxMTCSQLEffectResultBytes {
		return effect.ErrInvalid
	}
	activeKey := []byte(MTCSQLActiveEffectKey)
	key := mtcSQLEffectKey(claim.ID)
	activeWire, err := marshalMTCSQLEffect(mtcSQLActiveEffect{
		Version: 2, Claim: claim,
	})
	if err != nil {
		return err
	}
	claimedWire, err := marshalMTCSQLEffect(mtcSQLEffectRecord{
		Version: 2, Claim: claim, Phase: "claimed",
	})
	if err != nil {
		return err
	}
	completedWire, err := marshalMTCSQLEffect(mtcSQLEffectRecord{
		Version: 2, Claim: claim, Phase: "complete", Result: result,
	})
	if err != nil {
		return err
	}
	currentActive, activeErr := readMTCSQLEffectRow(db, bucket, activeKey)
	currentEffect, effectErr := readMTCSQLEffectRow(db, bucket, key)
	if activeErr != nil || effectErr != nil {
		return errors.Join(activeErr, effectErr, ErrMTCSQLEffectUncertain)
	}
	completed, err := completedMTCSQLEffectReadback(claim,
		currentActive, currentEffect, completedWire)
	if err != nil {
		return err
	}
	if completed {
		return nil
	}
	if !bytes.Equal(currentActive, activeWire) ||
		!bytes.Equal(currentEffect, claimedWire) {
		return ErrMTCSQLEffectConflict
	}
	tx := new(database.Tx)
	tx.Cmp(bucket, activeKey, activeWire)
	tx.Cmp(bucket, key, claimedWire)
	tx.Set(bucket, key, completedWire)
	tx.Del(bucket, activeKey)
	updateErr := db.DB.Update(tx)
	currentActive, activeErr = readMTCSQLEffectRow(db, bucket, activeKey)
	currentEffect, effectErr = readMTCSQLEffectRow(db, bucket, key)
	if activeErr != nil || effectErr != nil {
		return errors.Join(updateErr, activeErr, effectErr,
			ErrMTCSQLEffectUncertain)
	}
	completed, err = completedMTCSQLEffectReadback(claim,
		currentActive, currentEffect, completedWire)
	if err != nil {
		return err
	}
	if completed {
		return nil
	}
	if updateErr != nil && bytes.Equal(currentActive, activeWire) &&
		bytes.Equal(currentEffect, claimedWire) {
		return updateErr
	}
	return errors.Join(updateErr, fmt.Errorf("%w: result does not match durable state",
		ErrMTCSQLEffectUncertain))
}
