// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
)

const maxNoSQLViewEffectBytes = 16 << 10

type noSQLViewEffect struct {
	Version int          `json:"version"`
	Claim   effect.Claim `json:"claim"`
	Phase   string       `json:"phase"`
	Result  []byte       `json:"result,omitempty"`
}

func noSQLViewEffectKey(id [32]byte) []byte {
	key := make([]byte, 33)
	key[0] = 'e'
	copy(key[1:], id[:])
	return key
}

func encodeNoSQLViewEffect(value noSQLViewEffect) ([]byte, error) {
	if value.Version != 1 || !value.Claim.Valid() ||
		value.Phase != "pending" && value.Phase != "complete" ||
		value.Phase == "pending" && len(value.Result) != 0 ||
		value.Phase == "complete" && len(value.Result) == 0 {
		return nil, ErrView
	}
	wire, err := json.Marshal(value)
	if err != nil || len(wire) == 0 || len(wire) > maxNoSQLViewEffectBytes {
		return nil, errors.Join(err, ErrView)
	}
	return wire, nil
}

func (v *NoSQLView) readLocalEffectID(id [32]byte) (
	noSQLViewEffect, []byte, bool, error,
) {
	if v == nil || id == [32]byte{} {
		return noSQLViewEffect{}, nil, false, ErrView
	}
	wire, found, err := v.read(noSQLViewEffectKey(id),
		maxNoSQLViewEffectBytes)
	if err != nil || !found {
		return noSQLViewEffect{}, nil, false, err
	}
	var value noSQLViewEffect
	if json.Unmarshal(wire, &value) != nil {
		return noSQLViewEffect{}, nil, false, ErrView
	}
	canonical, err := encodeNoSQLViewEffect(value)
	if err != nil || !bytes.Equal(canonical, wire) ||
		value.Claim.ID != id {
		return noSQLViewEffect{}, nil, false,
			errors.Join(err, effect.ErrConflict)
	}
	return value, wire, true, nil
}

func (v *NoSQLView) readLocalEffect(claim effect.Claim) (
	noSQLViewEffect, []byte, bool, error,
) {
	if !claim.Valid() {
		return noSQLViewEffect{}, nil, false, ErrView
	}
	value, wire, found, err := v.readLocalEffectID(claim.ID)
	if err != nil || !found {
		return value, wire, found, err
	}
	if value.Claim != claim {
		return noSQLViewEffect{}, nil, false, effect.ErrConflict
	}
	return value, wire, true, nil
}

// beginLocalEffect grants an HSM call only after a fresh local pending intent
// was committed. An uncertain result remains unresolved even if readback
// shows the exact pending row, because an earlier call may already have run.
func (v *NoSQLView) beginLocalEffect(claim effect.Claim) error {
	pending, err := encodeNoSQLViewEffect(noSQLViewEffect{
		Version: 1, Claim: claim, Phase: "pending",
	})
	if err != nil {
		return err
	}
	key := noSQLViewEffectKey(claim.ID)
	tx := new(database.Tx)
	tx.Cmp(noSQLViewTable, key, nil)
	tx.Set(noSQLViewTable, key, pending)
	if err := v.db.Update(tx); err != nil {
		return errors.Join(err, effect.ErrUnresolved)
	}
	return nil
}

func (v *NoSQLView) completeLocalEffect(claim effect.Claim,
	result []byte,
) error {
	if len(result) == 0 {
		return ErrView
	}
	pending := noSQLViewEffect{
		Version: 1, Claim: claim, Phase: "pending",
	}
	pendingWire, err := encodeNoSQLViewEffect(pending)
	if err != nil {
		return err
	}
	complete := noSQLViewEffect{
		Version: 1, Claim: claim, Phase: "complete",
		Result: bytes.Clone(result),
	}
	completeWire, err := encodeNoSQLViewEffect(complete)
	if err != nil {
		return err
	}
	key := noSQLViewEffectKey(claim.ID)
	tx := new(database.Tx)
	tx.Cmp(noSQLViewTable, key, pendingWire)
	tx.Set(noSQLViewTable, key, completeWire)
	if err := v.db.Update(tx); err != nil {
		stored, wire, found, readErr := v.readLocalEffect(claim)
		if readErr == nil && found && stored.Phase == "complete" &&
			bytes.Equal(wire, completeWire) {
			return nil
		}
		if readErr == nil && errors.Is(err, database.ErrCompareFailed) {
			return effect.ErrConflict
		}
		return errors.Join(err, readErr, effect.ErrUnresolved)
	}
	return nil
}
