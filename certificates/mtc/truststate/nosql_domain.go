// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var trustTable = []byte("bigfoot_mtc_trust_v1")
var trustIdentityKey = []byte("identity")
var trustRoleKey = []byte("role")
var trustPolicyKey = []byte("policy")
var trustCheckpointKey = []byte("checkpoint")
var trustCRLKey = []byte("crl")

// ValueRequirement returns the table and maximum stored value size for one
// trust domain. SQL schema preparation must satisfy this bound before a
// service handle is opened. The returned table name is owned by the caller.
func ValueRequirement(maxPolicyBytes int) ([]byte, int, error) {
	if maxPolicyBytes <= 0 ||
		maxPolicyBytes > database.MaxBoundedGetValueBytes-40 {
		return nil, 0, ErrLimit
	}
	return bytes.Clone(trustTable), maxPolicyBytes + 40, nil
}

type boundedDatabase interface {
	database.DB
	GetBounded(bucket, key []byte, maxValueBytes int) ([]byte, error)
}

type nosqlDomain struct {
	db       boundedDatabase
	maxBytes int
	owned    bool
}

func newNoSQLDomain(db database.DB, maxBytes int,
	owned, createTable bool,
) (nosqlDomain, error) {
	bounded, ok := db.(boundedDatabase)
	table, requiredBytes, sizeErr := ValueRequirement(maxBytes)
	if !ok || bounded == nil || sizeErr != nil {
		return nosqlDomain{}, ErrState
	}
	generationPresent, err := nosql.TableExists(db, generationTable)
	if err != nil || generationPresent {
		return nosqlDomain{}, errors.Join(ErrState, err)
	}
	if createTable {
		if err := bounded.CreateTable(trustTable); err != nil {
			return nosqlDomain{}, err
		}
	}
	if verifier, ok := db.(interface {
		EnsureValueCapacity([]byte, int, bool) error
	}); ok {
		if err := verifier.EnsureValueCapacity(table, requiredBytes, false); err != nil {
			return nosqlDomain{}, err
		}
	}
	if verifier, ok := db.(interface {
		VerifyACMETransportCapacity(int) error
	}); ok {
		if err := verifier.VerifyACMETransportCapacity(requiredBytes); err != nil {
			return nosqlDomain{}, err
		}
	}
	return nosqlDomain{db: bounded, maxBytes: maxBytes,
		owned: owned}, nil
}

func (d nosqlDomain) read(key []byte, limit int) ([]byte, bool, error) {
	if d.db == nil || len(key) == 0 || limit <= 0 {
		return nil, false, ErrState
	}
	value, err := d.db.GetBounded(trustTable, key, limit)
	if database.IsErrNotFound(err) {
		return nil, false, nil
	}
	if err != nil || len(value) > limit {
		return nil, false, errors.Join(ErrState, err)
	}
	return value, true, nil
}

// compareAndSwap accepts only the exact state observed by the transition.
// An uncertain commit is checked by bounded readback before success is
// reported; a conflicting or unreadable result remains an error.
func (d nosqlDomain) compareAndSwap(key, previous, next []byte,
	found bool, limit int,
) error {
	if d.db == nil || len(key) == 0 || len(next) == 0 ||
		len(next) > limit {
		return ErrState
	}
	if !found {
		previous = nil
	}
	_, swapped, err := d.db.CmpAndSwap(trustTable, key, previous, next)
	if err == nil && swapped {
		return nil
	}
	if err != nil {
		stored, present, readErr := d.read(key, limit)
		if readErr == nil && present && bytes.Equal(stored, next) {
			return nil
		}
		return errors.Join(ErrState, err, readErr)
	}
	return ErrState
}

func (d nosqlDomain) initialize(identity, role string, existing bool) error {
	if len(identity) == 0 || len(identity) > 255 ||
		(role != "configuration" && role != "anchor") {
		return ErrState
	}
	stored, found, err := d.read(trustIdentityKey, 255)
	if err != nil || found != existing {
		return ErrState
	}
	storedRole, roleFound, err := d.read(trustRoleKey, 16)
	if err != nil || roleFound != found {
		return ErrState
	}
	if existing {
		if !bytes.Equal(stored, []byte(identity)) ||
			!bytes.Equal(storedRole, []byte(role)) {
			return ErrState
		}
		return nil
	}
	for _, key := range [][]byte{trustPolicyKey, trustCheckpointKey,
		trustCRLKey} {
		_, present, err := d.read(key, d.maxBytes+40)
		if err != nil || present {
			return ErrState
		}
	}
	tx := new(database.Tx)
	tx.Cmp(trustTable, trustIdentityKey, nil)
	tx.Cmp(trustTable, trustRoleKey, nil)
	tx.Set(trustTable, trustIdentityKey, []byte(identity))
	tx.Set(trustTable, trustRoleKey, []byte(role))
	writeErr := d.db.Update(tx)
	actualIdentity, identityFound, identityErr := d.read(trustIdentityKey, 255)
	actualRole, actualRoleFound, roleErr := d.read(trustRoleKey, 16)
	if identityErr == nil && roleErr == nil && identityFound &&
		actualRoleFound && bytes.Equal(actualIdentity, []byte(identity)) &&
		bytes.Equal(actualRole, []byte(role)) {
		return nil
	}
	return errors.Join(ErrState, writeErr, identityErr, roleErr)
}

func encodeRecord(value Snapshot, payload bool) ([]byte, error) {
	if value.Version == 0 ||
		payload && (len(value.Payload) == 0 ||
			sha256.Sum256(value.Payload) != value.Digest) {
		return nil, ErrState
	}
	length := 40
	if payload {
		length += len(value.Payload)
	}
	wire := make([]byte, length)
	binary.BigEndian.PutUint64(wire[:8], value.Version)
	copy(wire[8:40], value.Digest[:])
	if payload {
		copy(wire[40:], value.Payload)
	}
	return wire, nil
}

func (d nosqlDomain) readRecord(maxBytes int, payload bool) (
	Snapshot, bool, error,
) {
	if maxBytes <= 0 {
		return Snapshot{}, false, ErrState
	}
	if maxBytes > d.maxBytes {
		maxBytes = d.maxBytes
	}
	wire, found, err := d.read(trustPolicyKey, maxBytes+40)
	if err != nil || !found {
		return Snapshot{}, found, err
	}
	if len(wire) < 40 || !payload && len(wire) != 40 ||
		payload && len(wire) == 40 {
		return Snapshot{}, false, ErrState
	}
	result := Snapshot{Version: binary.BigEndian.Uint64(wire[:8])}
	copy(result.Digest[:], wire[8:40])
	if result.Version == 0 {
		return Snapshot{}, false, ErrState
	}
	if payload {
		result.Payload = bytes.Clone(wire[40:])
		if sha256.Sum256(result.Payload) != result.Digest {
			return Snapshot{}, false, ErrState
		}
	}
	return result, true, nil
}

func (d nosqlDomain) writeRecord(previous Snapshot, found bool,
	next Snapshot, payload bool,
) error {
	if len(next.Payload) > d.maxBytes {
		return ErrLimit
	}
	nextWire, err := encodeRecord(next, payload)
	if err != nil {
		return err
	}
	var priorWire []byte
	if found {
		priorWire, err = encodeRecord(previous, payload)
		if err != nil {
			return err
		}
	}
	return d.compareAndSwap(trustPolicyKey, priorWire, nextWire,
		found, d.maxBytes+40)
}

func encodeCheckpoint(value Checkpoint) ([]byte, error) {
	if value.Size == 0 || value.Size > merkle.MaxTreeSize {
		return nil, ErrState
	}
	wire := make([]byte, 40)
	binary.BigEndian.PutUint64(wire[:8], value.Size)
	copy(wire[8:], value.Root[:])
	return wire, nil
}

func (d nosqlDomain) readCheckpoint() (Checkpoint, bool, error) {
	wire, found, err := d.read(trustCheckpointKey, 40)
	if err != nil || !found {
		return Checkpoint{}, found, err
	}
	if len(wire) != 40 {
		return Checkpoint{}, false, ErrState
	}
	value := Checkpoint{Size: binary.BigEndian.Uint64(wire[:8])}
	copy(value.Root[:], wire[8:])
	if value.Size == 0 || value.Size > merkle.MaxTreeSize {
		return Checkpoint{}, false, ErrState
	}
	return value, true, nil
}

func (d nosqlDomain) writeCheckpoint(previous Checkpoint, found bool,
	next Checkpoint,
) error {
	nextWire, err := encodeCheckpoint(next)
	if err != nil {
		return err
	}
	var priorWire []byte
	if found {
		priorWire, err = encodeCheckpoint(previous)
		if err != nil {
			return err
		}
	}
	return d.compareAndSwap(trustCheckpointKey, priorWire, nextWire,
		found, 40)
}

func encodeCRL(value CRLHighWater) ([]byte, error) {
	if value.PolicyVersion == 0 || value.Number < 0 {
		return nil, ErrState
	}
	wire := make([]byte, 80)
	binary.BigEndian.PutUint64(wire[:8], value.PolicyVersion)
	copy(wire[8:40], value.PolicyDigest[:])
	binary.BigEndian.PutUint64(wire[40:48], uint64(value.Number))
	copy(wire[48:80], value.DERHash[:])
	return wire, nil
}

func (d nosqlDomain) readCRL() (CRLHighWater, bool, error) {
	wire, found, err := d.read(trustCRLKey, 80)
	if err != nil || !found {
		return CRLHighWater{}, found, err
	}
	if len(wire) != 80 || binary.BigEndian.Uint64(wire[40:48]) > math.MaxInt64 {
		return CRLHighWater{}, false, ErrState
	}
	value := CRLHighWater{
		PolicyVersion: binary.BigEndian.Uint64(wire[:8]),
		Number:        int64(binary.BigEndian.Uint64(wire[40:48])),
	}
	copy(value.PolicyDigest[:], wire[8:40])
	copy(value.DERHash[:], wire[48:80])
	if value.PolicyVersion == 0 {
		return CRLHighWater{}, false, ErrState
	}
	return value, true, nil
}

func (d nosqlDomain) writeCRL(previous CRLHighWater, found bool,
	next CRLHighWater,
) error {
	nextWire, err := encodeCRL(next)
	if err != nil {
		return err
	}
	var priorWire []byte
	if found {
		priorWire, err = encodeCRL(previous)
		if err != nil {
			return err
		}
	}
	return d.compareAndSwap(trustCRLKey, priorWire, nextWire, found, 80)
}

func (d nosqlDomain) Close() error {
	if d.owned {
		return d.db.Close()
	}
	return nil
}

var _ domain = nosqlDomain{}
