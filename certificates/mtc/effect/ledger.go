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

	"go.etcd.io/bbolt"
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

func Init(tx *bbolt.Tx) error {
	bucket, err := tx.CreateBucketIfNotExists(bucketName)
	if err != nil {
		return err
	}
	meta := tx.Bucket([]byte("meta"))
	if meta == nil {
		return ErrCorrupt
	}
	if meta.Get(pendingKey) == nil {
		key, _ := bucket.Cursor().First()
		if key != nil || meta.Get(generationKey) != nil {
			return ErrCorrupt
		}
		return meta.Put(pendingKey, make([]byte, 8))
	}
	if len(meta.Get(pendingKey)) != 8 {
		return ErrCorrupt
	}
	if meta.Get(generationKey) == nil {
		key, _ := bucket.Cursor().First()
		if key != nil || binary.BigEndian.Uint64(meta.Get(pendingKey)) != 0 {
			return ErrCorrupt
		}
	}
	return nil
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

func Lookup(tx *bbolt.Tx, id [32]byte) (Result, bool, error) {
	if id == [32]byte{} {
		return Result{}, false, ErrInvalid
	}
	bucket := tx.Bucket(bucketName)
	if bucket == nil {
		return Result{}, false, ErrCorrupt
	}
	data := bucket.Get(id[:])
	if data == nil {
		return Result{}, false, nil
	}
	result, err := decode(id, data)
	return result, err == nil, err
}

// Begin persists a one-shot effect intent. A higher generation cannot be
// accepted while an earlier result is pending. Old generations may only read.
func Begin(tx *bbolt.Tx, claim Claim) (Result, bool, error) {
	if !claim.Valid() {
		return Result{}, false, ErrInvalid
	}
	meta := tx.Bucket([]byte("meta"))
	bucket := tx.Bucket(bucketName)
	if meta == nil || bucket == nil {
		return Result{}, false, ErrCorrupt
	}
	current := meta.Get(generationKey)
	pending := meta.Get(pendingKey)
	if current != nil && len(current) != 8 {
		return Result{}, false, ErrCorrupt
	}
	if len(pending) != 8 {
		return Result{}, false, ErrCorrupt
	}
	pendingCount := binary.BigEndian.Uint64(pending)
	if prior, found, err := Lookup(tx, claim.ID); err != nil {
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
	if err := bucket.Put(claim.ID[:], encode(claim, false, nil)); err != nil {
		return Result{}, false, err
	}
	if pendingCount == ^uint64(0) {
		return Result{}, false, ErrCorrupt
	}
	var nextPending [8]byte
	binary.BigEndian.PutUint64(nextPending[:], pendingCount+1)
	if err := meta.Put(pendingKey, nextPending[:]); err != nil {
		return Result{}, false, err
	}
	var next [8]byte
	binary.BigEndian.PutUint64(next[:], claim.Generation)
	if err := meta.Put(generationKey, next[:]); err != nil {
		return Result{}, false, err
	}
	return Result{Claim: claim}, true, nil
}

// Complete persists the exact reply before the service acknowledges success.
// It never replaces an existing reply with different bytes.
func Complete(tx *bbolt.Tx, claim Claim, result []byte) error {
	if !claim.Valid() || len(result) == 0 || len(result) > maxResultBytes {
		return ErrInvalid
	}
	prior, found, err := Lookup(tx, claim.ID)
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
	meta := tx.Bucket([]byte("meta"))
	if meta == nil || len(meta.Get(pendingKey)) != 8 {
		return ErrCorrupt
	}
	count := binary.BigEndian.Uint64(meta.Get(pendingKey))
	if count == 0 {
		return ErrCorrupt
	}
	if err := tx.Bucket(bucketName).Put(claim.ID[:], encode(claim, true, result)); err != nil {
		return err
	}
	var nextPending [8]byte
	binary.BigEndian.PutUint64(nextPending[:], count-1)
	return meta.Put(pendingKey, nextPending[:])
}
