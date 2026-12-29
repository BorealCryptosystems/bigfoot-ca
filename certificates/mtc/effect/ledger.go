// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package effect records exact results of private MTC service operations.
// Its records are independent of the CA SQL claim registry. A pending record
// is never implicitly retried or discarded after a crash.
package effect

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/smallstep/nosql/database"
)

var ErrInvalid = errors.New("mtc effect: invalid identity")
var ErrConflict = errors.New("mtc effect: conflicting identity or generation")
var ErrCorrupt = errors.New("mtc effect: corrupt durable record")
var ErrUnresolved = errors.New("mtc effect: prior result is unresolved")

const headerBytes = 8 + 1 + 32 + 1 + 4
const maxResultBytes = 16 << 10

var bucketName = []byte("fenced-effects-v2")
var generationKey = []byte("fenced-effects-generation-v2")
var pendingKey = []byte("fenced-effects-pending-v2")

// Claim is the exact identity supplied by a CA after its SQL one-shot claim.
// Kind separates different effects even if their input digests coincide.
type Claim struct {
	Generation uint64
	ID         [32]byte
	Digest     [32]byte
	Kind       byte
}

func (c Claim) Valid() bool {
	return c.Generation != 0 && c.ID != [32]byte{} &&
		c.Digest != [32]byte{} && c.Kind != 0
}

type Result struct {
	Claim    Claim
	Complete bool
	Bytes    []byte
}

// Claimer is owned by the CA, not the Guard or Mirror. Claim must fail closed
// unless the durable SQL owner generation and physical lease are valid.
// Complete records only a result already verified in its independent domain.
type Claimer interface {
	Generation() uint64
	Claim(Claim) error
	Result(Claim) ([]byte, bool, error)
	Complete(Claim, []byte) error
}

// PayloadDigest binds the operation kind and its typed, canonically encoded
// input. Both RPC peers compute it independently; callers do not choose the
// digest of an unrelated request.
func PayloadDigest(kind byte, input any) ([32]byte, error) {
	if kind == 0 || input == nil {
		return [32]byte{}, ErrInvalid
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		return [32]byte{}, err
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("bigfoot-ca/mtc-effect/v2\x00"))
	_, _ = hash.Write([]byte{kind})
	_, _ = hash.Write(encoded)
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest, nil
}

// InitTransaction initializes the effect records within the caller's transaction.
func InitTransaction(tx database.WriteTransaction) error {
	if err := tx.CreateTable(bucketName); err != nil {
		return err
	}
	present, err := tx.TableExists([]byte("meta"))
	if err != nil {
		return err
	}
	if !present {
		return ErrCorrupt
	}
	pending, err := effectRecord(tx, []byte("meta"), pendingKey)
	if err != nil {
		return err
	}
	generation, err := effectRecord(tx, []byte("meta"), generationKey)
	if err != nil {
		return err
	}
	nonempty := false
	if pending == nil || generation == nil {
		if err := tx.Scan(bucketName, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
			nonempty = true
			return false, nil
		}); err != nil {
			return err
		}
	}
	if pending == nil {
		if nonempty || generation != nil {
			return ErrCorrupt
		}
		return tx.Set([]byte("meta"), pendingKey, make([]byte, 8))
	}
	if len(pending) != 8 {
		return ErrCorrupt
	}
	if generation == nil && (nonempty || binary.BigEndian.Uint64(pending) != 0) {
		return ErrCorrupt
	}
	return nil
}

func effectRecord(tx database.ReadTransaction, table, key []byte) ([]byte, error) {
	value, err := tx.Get(table, key)
	if database.IsErrNotFound(err) && !errors.Is(err, database.ErrTableNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.Join(ErrCorrupt, err)
	}
	return value, nil
}

func encode(claim Claim, complete bool, result []byte) []byte {
	data := make([]byte, headerBytes+len(result))
	binary.BigEndian.PutUint64(data[:8], claim.Generation)
	data[8] = claim.Kind
	copy(data[9:41], claim.Digest[:])
	if complete {
		data[41] = 1
	}
	binary.BigEndian.PutUint32(data[42:46], uint32(len(result)))
	copy(data[headerBytes:], result)
	return data
}

func decode(id [32]byte, data []byte) (Result, error) {
	if len(data) < headerBytes || data[41] > 1 ||
		binary.BigEndian.Uint32(data[42:46]) != uint32(len(data)-headerBytes) ||
		len(data)-headerBytes > maxResultBytes {
		return Result{}, ErrCorrupt
	}
	result := Result{
		Claim: Claim{
			Generation: binary.BigEndian.Uint64(data[:8]),
			ID:         id,
			Kind:       data[8],
		},
		Complete: data[41] == 1,
		Bytes:    bytes.Clone(data[headerBytes:]),
	}
	copy(result.Claim.Digest[:], data[9:41])
	if !result.Claim.Valid() || !result.Complete && len(result.Bytes) != 0 {
		return Result{}, ErrCorrupt
	}
	return result, nil
}

// LookupTransaction observes one exact stored effect without changing it.
func LookupTransaction(tx database.ReadTransaction, id [32]byte) (Result, bool, error) {
	return lookupTransaction(tx, id, id[:])
}

func lookupTransaction(tx database.ReadTransaction, id [32]byte, key []byte) (Result, bool, error) {
	if id == [32]byte{} {
		return Result{}, false, ErrInvalid
	}
	data, err := effectRecord(tx, bucketName, key)
	if err != nil {
		return Result{}, false, err
	}
	if data == nil {
		return Result{}, false, nil
	}
	result, err := decode(id, data)
	return result, err == nil, err
}

// BeginTransaction persists a one-shot intent. A newer generation cannot
// proceed while any prior effect remains unresolved.
func BeginTransaction(tx database.WriteTransaction, claim Claim) (Result, bool, error) {
	return beginTransaction(tx, claim, claim.ID[:])
}

func beginTransaction(tx database.WriteTransaction, claim Claim, key []byte) (Result, bool, error) {
	if !claim.Valid() {
		return Result{}, false, ErrInvalid
	}
	current, err := effectRecord(tx, []byte("meta"), generationKey)
	if err != nil {
		return Result{}, false, err
	}
	pending, err := effectRecord(tx, []byte("meta"), pendingKey)
	if err != nil {
		return Result{}, false, err
	}
	if current != nil && len(current) != 8 || len(pending) != 8 {
		return Result{}, false, ErrCorrupt
	}
	pendingCount := binary.BigEndian.Uint64(pending)
	if prior, found, err := lookupTransaction(tx, claim.ID, key); err != nil {
		return Result{}, false, err
	} else if found {
		if prior.Claim != claim {
			return Result{}, false, ErrConflict
		}
		return prior, false, nil
	}
	if pendingCount != 0 {
		return Result{}, false, ErrUnresolved
	}
	if len(current) == 8 {
		generation := binary.BigEndian.Uint64(current)
		if generation == 0 || claim.Generation < generation {
			return Result{}, false, ErrConflict
		}
	}
	if err := tx.Set(bucketName, key, encode(claim, false, nil)); err != nil {
		return Result{}, false, err
	}
	if pendingCount == ^uint64(0) {
		return Result{}, false, ErrCorrupt
	}
	var nextPending [8]byte
	binary.BigEndian.PutUint64(nextPending[:], pendingCount+1)
	if err := tx.Set([]byte("meta"), pendingKey, nextPending[:]); err != nil {
		return Result{}, false, err
	}
	var next [8]byte
	binary.BigEndian.PutUint64(next[:], claim.Generation)
	if err := tx.Set([]byte("meta"), generationKey, next[:]); err != nil {
		return Result{}, false, err
	}
	return Result{Claim: claim}, true, nil
}

// CompleteTransaction retains the exact reply before acknowledgement. It
// never replaces a completed reply with different bytes.
func CompleteTransaction(tx database.WriteTransaction, claim Claim, result []byte) error {
	return completeTransaction(tx, claim, result, claim.ID[:])
}

func completeTransaction(tx database.WriteTransaction, claim Claim, result, key []byte) error {
	if !claim.Valid() || len(result) == 0 || len(result) > maxResultBytes {
		return ErrInvalid
	}
	prior, found, err := lookupTransaction(tx, claim.ID, key)
	if err != nil {
		return err
	}
	if !found || prior.Claim != claim {
		return ErrConflict
	}
	if prior.Complete {
		if bytes.Equal(prior.Bytes, result) {
			return nil
		}
		return ErrConflict
	}
	pending, err := effectRecord(tx, []byte("meta"), pendingKey)
	if err != nil {
		return err
	}
	if len(pending) != 8 {
		return ErrCorrupt
	}
	count := binary.BigEndian.Uint64(pending)
	if count == 0 {
		return ErrCorrupt
	}
	if err := tx.Set(bucketName, key, encode(claim, true, result)); err != nil {
		return err
	}
	var next [8]byte
	binary.BigEndian.PutUint64(next[:], count-1)
	return tx.Set([]byte("meta"), pendingKey, next[:])
}
