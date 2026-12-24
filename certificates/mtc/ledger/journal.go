// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package ledger persists the exact MTC entries and an incremental SHA-256
// Merkle frontier. The store owns one active log, not the CA's AuthDB.
package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"go.etcd.io/bbolt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrConflict = errors.New("mtc ledger: request has different entry")
var ErrLimit = errors.New("mtc ledger: log capacity reached")
var ErrCorrupt = errors.New("mtc ledger: inconsistent state")

var metaBucket = []byte("meta")
var entriesBucket = []byte("entries")
var intentsBucket = []byte("intents")
var nodesBucket = []byte("nodes")
var publishedIntervalsBucket = []byte("published-intervals")
var issuancePayloadBucket = []byte("issuance-payload")
var completedCertificateBucket = []byte("completed-certificates")
var completedSerialBucket = []byte("completed-serials")
var acmeOrdersBucket = []byte("acme-orders")
var landmarksBucket = []byte("landmarks")
var landmarkSizesBucket = []byte("landmark-sizes")
var originKey = []byte("origin")
var sizeKey = []byte("size")
var rootKey = []byte("root")
var frontierKey = []byte("frontier")
var publishedKey = []byte("published")
var pendingKey = []byte("pending-checkpoint")
var fencedCheckpointKey = []byte("fenced-checkpoints-v2")

const frontierLevels = 48
const frontierBytes = frontierLevels * 32

// Journal is one bbolt file. bbolt's file lock excludes a second active
// opener; callers must keep the journal open for the CA lifetime.
type Journal struct {
	// Serializes only the final snapshot swap with advances of the local tree.
	publicationMu         sync.RWMutex
	db                    *bbolt.DB
	origin                string
	maxEntries            uint64
	workerBound           atomic.Bool
	landmarkBound         atomic.Bool
	checkpointFenced      atomic.Bool
	checkpointFencedReady atomic.Bool
}

// BindWorker prevents two checkpoint coordinators from using the same open
// journal. The binding lasts for the journal's lifetime.
func (j *Journal) BindWorker() bool {
	return j != nil && j.db != nil && j.workerBound.CompareAndSwap(false, true)
}

// EnableFencedCheckpoints is called during SQL owner startup before any
// checkpoint worker is started. Existing local checkpoint history cannot be
// relabeled as claimed SQL history from configuration alone.
func (j *Journal) EnableFencedCheckpoints() error {
	if j == nil || j.db == nil || j.workerBound.Load() {
		return ErrCorrupt
	}
	j.checkpointFenced.Store(true)
	err := j.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if meta == nil {
			return ErrCorrupt
		}
		if marker := meta.Get(fencedCheckpointKey); marker != nil {
			if !bytes.Equal(marker, []byte("v2")) {
				return ErrCorrupt
			}
			return nil
		}
		published, err := decodePublished(meta)
		if err != nil || published.Size != 0 || meta.Get(pendingKey) != nil {
			return ErrConflict
		}
		state, err := readState(meta)
		if err != nil || state.Size != 0 ||
			state.Root != merkle.EmptyHash() ||
			published.Root != merkle.EmptyHash() {
			return ErrConflict
		}
		return meta.Put(fencedCheckpointKey, []byte("v2"))
	})
	if err == nil {
		j.checkpointFencedReady.Store(true)
	}
	return err
}

// FencedCheckpointsReady reports that the v2 marker was read or persisted.
func (j *Journal) FencedCheckpointsReady() bool {
	return j != nil && j.checkpointFencedReady.Load()
}

// BindLandmarkManager allows one supervised landmark loop per open log.
func (j *Journal) BindLandmarkManager() bool {
	return j != nil && j.db != nil && j.landmarkBound.CompareAndSwap(false, true)
}

// Record binds one exact entry to the authority's idempotency key.
type Record struct {
	RequestID [32]byte
	Wire      []byte
}

// Open creates or opens one durable log. maxEntries is a configured maximum,
// not a preallocation. A file is created with mode 0600 on Unix.
func Open(path, origin string, maxEntries uint64) (*Journal, error) {
	if err := (checkpoint.State{Origin: origin, Root: merkle.EmptyHash()}).Validate(); err != nil || maxEntries == 0 || maxEntries > merkle.MaxTreeSize || path == "" {
		return nil, checkpoint.ErrInvalid
	}
	db, err := bbolt.Open(path, 0600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	j := &Journal{db: db, origin: origin, maxEntries: maxEntries}
	if err := db.Update(func(tx *bbolt.Tx) error {
		meta, err := tx.CreateBucketIfNotExists(metaBucket)
		if err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(entriesBucket); err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(intentsBucket); err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(nodesBucket); err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(publishedIntervalsBucket); err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(issuancePayloadBucket); err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(completedCertificateBucket); err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(completedSerialBucket); err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(acmeOrdersBucket); err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(landmarksBucket); err != nil {
			return err
		}
		if _, err = tx.CreateBucketIfNotExists(landmarkSizesBucket); err != nil {
			return err
		}
		old := meta.Get(originKey)
		if old != nil && !bytes.Equal(old, []byte(origin)) {
			return ErrConflict
		}
		if old == nil {
			if err = meta.Put(originKey, []byte(origin)); err != nil {
				return err
			}
			if err = meta.Put(sizeKey, make([]byte, 8)); err != nil {
				return err
			}
			if err = meta.Put(frontierKey, make([]byte, frontierBytes)); err != nil {
				return err
			}
			root := merkle.EmptyHash()
			if err := meta.Put(rootKey, root[:]); err != nil {
				return err
			}
			var empty [8 + 32]byte
			copy(empty[8:], root[:])
			return meta.Put(publishedKey, empty[:])
		}
		_, err = readState(meta)
		if err != nil {
			return err
		}
		if len(meta.Get(publishedKey)) != 8+32 {
			return ErrCorrupt
		}
		if marker := meta.Get(fencedCheckpointKey); marker != nil {
			if !bytes.Equal(marker, []byte("v2")) {
				return ErrCorrupt
			}
			j.checkpointFenced.Store(true)
			j.checkpointFencedReady.Store(true)
		}
		return nil
	}); err != nil {
		_ = db.Close()
		return nil, err
	}
	return j, nil
}

func (j *Journal) Close() error {
	if j == nil || j.db == nil {
		return nil
	}
	return j.db.Close()
}

func indexKey(index uint64) [8]byte {
	var key [8]byte
	binary.BigEndian.PutUint64(key[:], index)
	return key
}

func readState(meta *bbolt.Bucket) (checkpoint.State, error) {
	if meta == nil {
		return checkpoint.State{}, ErrCorrupt
	}
	return decodeState(string(meta.Get(originKey)), meta.Get(sizeKey),
		meta.Get(rootKey), meta.Get(frontierKey))
}

// decodeState validates the complete Merkle frontier independently of its
// storage driver. Callers must read these fields from one consistent revision.
func decodeState(origin string, sizeData, rootData, frontier []byte) (
	checkpoint.State, error,
) {
	if len(sizeData) != 8 || len(rootData) != 32 || len(frontier) != frontierBytes {
		return checkpoint.State{}, ErrCorrupt
	}
	size := binary.BigEndian.Uint64(sizeData)
	if size > merkle.MaxTreeSize {
		return checkpoint.State{}, ErrCorrupt
	}
	var root merkle.Hash
	copy(root[:], rootData)
	if root != rootFromFrontier(size, frontier) {
		return checkpoint.State{}, ErrCorrupt
	}
	state := checkpoint.State{Origin: origin, Size: size, Root: root}
	if state.Validate() != nil {
		return checkpoint.State{}, ErrCorrupt
	}
	return state, nil
}

func rootFromFrontier(size uint64, frontier []byte) merkle.Hash {
	if size == 0 {
		return merkle.EmptyHash()
	}
	var result merkle.Hash
	first := true
	for level := 0; level < frontierLevels; level++ {
		if size&(uint64(1)<<level) == 0 {
			continue
		}
		var node merkle.Hash
		copy(node[:], frontier[level*32:(level+1)*32])
		if first {
			result = node
			first = false
		} else {
			result = merkle.NodeHash(node, result)
		}
	}
	return result
}

type nodeWrite struct {
	level uint8
	index uint64
	hash  merkle.Hash
}

func addToFrontier(size uint64, frontier []byte, entry []byte) (merkle.Hash, []nodeWrite) {
	node := merkle.LeafHash(entry)
	writes := []nodeWrite{{level: 0, index: size, hash: node}}
	level := 0
	for size&(uint64(1)<<level) != 0 {
		var left merkle.Hash
		copy(left[:], frontier[level*32:(level+1)*32])
		node = merkle.NodeHash(left, node)
		level++
		writes = append(writes, nodeWrite{level: uint8(level), index: size >> level, hash: node})
	}
	copy(frontier[level*32:(level+1)*32], node[:])
	return rootFromFrontier(size+1, frontier), writes
}

func nodeKey(level uint8, index uint64) [9]byte {
	var key [9]byte
	key[0] = level
	binary.BigEndian.PutUint64(key[1:], index)
	return key
}

func saveNodes(bucket *bbolt.Bucket, writes []nodeWrite) error {
	for _, write := range writes {
		key := nodeKey(write.level, write.index)
		if bucket.Get(key[:]) != nil {
			return ErrCorrupt
		}
		if err := bucket.Put(key[:], write.hash[:]); err != nil {
			return err
		}
	}
	return nil
}

func (j *Journal) State() (checkpoint.State, error) {
	if j == nil || j.db == nil {
		return checkpoint.State{}, ErrCorrupt
	}
	var state checkpoint.State
	err := j.db.View(func(tx *bbolt.Tx) error {
		var err error
		state, err = readState(tx.Bucket(metaBucket))
		return err
	})
	return state, err
}

// Append records an already authorized request and its exact MTC wire entry.
// The request ID must be derived by the authority from its authenticated
// principal, provisioner, operation, and request digest. An idempotent retry
// returns the original index; a different entry under the ID is rejected.
func (j *Journal) Append(requestID [32]byte, entry []byte) (uint64, error) {
	owned := bytes.Clone(entry)
	return j.AppendWithIndex(requestID, func(uint64) ([]byte, error) {
		return owned, nil
	})
}

// AppendWithIndex builds the exact entry inside the append transaction, so
// certificates whose serial contains the log index cannot race another
// request. The callback must be deterministic, local, and free of side effects;
// it may be called again for an idempotent retry at the original index.
func (j *Journal) AppendWithIndex(requestID [32]byte,
	build func(index uint64) ([]byte, error),
) (uint64, error) {
	if build == nil {
		return 0, checkpoint.ErrInvalid
	}
	return j.AppendIssuance(requestID, func(index uint64) ([]byte, []byte, error) {
		entry, err := build(index)
		return entry, nil, err
	})
}

// AppendIssuance persists an exact, public issuance payload in the same
// transaction as its indexed log entry. The payload may be the unsigned TBS;
// its SPKI is needed to complete issuance after the HTTP request has ended.
func (j *Journal) AppendIssuance(requestID [32]byte,
	build func(index uint64) (entry, payload []byte, err error),
) (uint64, error) {
	return j.appendIssuance(requestID, build, nil, false)
}

// AppendAuthorizedIssuance reuses a durable entry for an authority-bound
// idempotency ID only when the current authorized content matches the prior
// durable payload. The caller may ignore a changed absolute validity window
// but must reject a changed lifetime or any other certificate content.
// The authority must bind that ID to principal, provisioner, request content,
// and a client-selected nonce before calling this method.
func (j *Journal) AppendAuthorizedIssuance(requestID [32]byte,
	build func(index uint64) (entry, payload []byte, err error),
	validateRetry func(index uint64, priorPayload []byte) error,
) (uint64, error) {
	if validateRetry == nil {
		return 0, checkpoint.ErrInvalid
	}
	return j.appendIssuance(requestID, build, validateRetry, false)
}

// AppendFencedIssuance accepts only an exact SQL claim already reserved for
// this request, index, entry and payload. Completion of that claim remains the
// issuer's responsibility after it reads back the local append. effects is
// the runtime-owned SQL claimer: Result must reject an absent or conflicting
// claim, and its Claim operation must have used the pinned owner lease.
func (j *Journal) AppendFencedIssuance(effects effect.Claimer,
	claim effect.Claim, requestID [32]byte, index uint64,
	entry, payload []byte,
) (uint64, error) {
	if j == nil || !j.checkpointFencedReady.Load() ||
		effects == nil || effects.Generation() == 0 ||
		claim.Generation != effects.Generation() {
		return 0, ErrConflict
	}
	expected, err := AppendEffectClaim(effects.Generation(),
		requestID, index, entry, payload)
	if err != nil || claim != expected {
		return 0, ErrConflict
	}
	_, complete, err := effects.Result(claim)
	if err != nil {
		return 0, err
	}
	if complete {
		return 0, ErrConflict
	}
	return j.appendIssuance(requestID,
		func(actual uint64) ([]byte, []byte, error) {
			if actual != index {
				return nil, nil, ErrConflict
			}
			return entry, payload, nil
		},
		func(uint64, []byte) error {
			return ErrConflict
		}, true)
}

func (j *Journal) appendIssuance(requestID [32]byte,
	build func(index uint64) (entry, payload []byte, err error),
	validateRetry func(index uint64, priorPayload []byte) error,
	allowFenced bool,
) (uint64, error) {
	if j == nil || j.db == nil || requestID == [32]byte{} ||
		build == nil || (j.checkpointFenced.Load() && !allowFenced) ||
		(allowFenced && !j.checkpointFencedReady.Load()) {
		return 0, checkpoint.ErrInvalid
	}
	j.publicationMu.RLock()
	defer j.publicationMu.RUnlock()
	var index uint64
	err := j.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if meta == nil {
			return ErrCorrupt
		}
		marker := meta.Get(fencedCheckpointKey)
		if allowFenced {
			if !bytes.Equal(marker, []byte("v2")) {
				return ErrConflict
			}
		} else if marker != nil {
			return ErrConflict
		}
		entries := tx.Bucket(entriesBucket)
		intents := tx.Bucket(intentsBucket)
		payloads := tx.Bucket(issuancePayloadBucket)
		nodes := tx.Bucket(nodesBucket)
		state, err := readState(meta)
		if err != nil {
			return err
		}
		if prior := intents.Get(requestID[:]); prior != nil {
			if len(prior) != 8+32 {
				return ErrCorrupt
			}
			index = binary.BigEndian.Uint64(prior[:8])
			key := indexKey(index)
			stored := entries.Get(key[:])
			leaf := merkle.LeafHash(stored)
			if stored == nil || !bytes.Equal(leaf[:], prior[8:]) {
				return ErrCorrupt
			}
			if validateRetry != nil {
				priorPayload := payloads.Get(requestID[:])
				if len(priorPayload) == 0 {
					return ErrCorrupt
				}
				return validateRetry(index, priorPayload)
			}
			entry, payload, err := build(index)
			if err != nil {
				return err
			}
			if _, err := merkle.ParseLogEntry(entry); err != nil {
				return err
			}
			if !bytes.Equal(stored, entry) {
				return ErrConflict
			}
			if !bytes.Equal(payloads.Get(requestID[:]), payload) {
				return ErrConflict
			}
			return nil
		}
		if state.Size >= j.maxEntries {
			return ErrLimit
		}
		index = state.Size
		entry, payload, err := build(index)
		if err != nil {
			return err
		}
		if _, err := merkle.ParseLogEntry(entry); err != nil {
			return err
		}
		key := indexKey(index)
		if entries.Get(key[:]) != nil {
			return ErrCorrupt
		}
		frontier := append([]byte(nil), meta.Get(frontierKey)...)
		leaf := merkle.LeafHash(entry)
		nextRoot, nodeWrites := addToFrontier(state.Size, frontier, entry)
		nextSize := state.Size + 1
		var sizeData [8]byte
		binary.BigEndian.PutUint64(sizeData[:], nextSize)
		var intent [8 + 32]byte
		binary.BigEndian.PutUint64(intent[:8], index)
		copy(intent[8:], leaf[:])
		for _, write := range []struct {
			bucket     *bbolt.Bucket
			key, value []byte
		}{
			{entries, key[:], entry},
			{intents, requestID[:], intent[:]},
			{meta, frontierKey, frontier},
			{meta, sizeKey, sizeData[:]},
			{meta, rootKey, nextRoot[:]},
		} {
			if err := write.bucket.Put(write.key, write.value); err != nil {
				return err
			}
		}
		if len(payload) > 0 {
			if err := payloads.Put(requestID[:], payload); err != nil {
				return err
			}
		}
		return saveNodes(nodes, nodeWrites)
	})
	return index, err
}

// AppendBatch atomically verifies and appends a complete checkpoint interval.
// It is used by the mirror after authenticating the CA's checkpoint signature.
// No entry is committed if the resulting root differs from candidate.Root.
func (j *Journal) AppendBatch(records []Record, candidate checkpoint.Candidate) error {
	if j == nil || j.db == nil || candidate.Origin != j.origin ||
		j.checkpointFenced.Load() ||
		candidate.Validate() != nil || len(records) == 0 ||
		uint64(len(records)) != candidate.Size-candidate.PreviousSize {
		return checkpoint.ErrInvalid
	}
	seen := make(map[[32]byte]struct{}, len(records))
	for _, record := range records {
		if record.RequestID == [32]byte{} {
			return checkpoint.ErrInvalid
		}
		if _, duplicate := seen[record.RequestID]; duplicate {
			return ErrConflict
		}
		seen[record.RequestID] = struct{}{}
		if _, err := merkle.ParseLogEntry(record.Wire); err != nil {
			return err
		}
	}
	j.publicationMu.RLock()
	defer j.publicationMu.RUnlock()
	return j.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if meta == nil {
			return ErrCorrupt
		}
		if meta.Get(fencedCheckpointKey) != nil {
			return ErrConflict
		}
		entries := tx.Bucket(entriesBucket)
		intents := tx.Bucket(intentsBucket)
		nodes := tx.Bucket(nodesBucket)
		state, err := readState(meta)
		if err != nil {
			return err
		}
		if state == candidate.State {
			for offset, record := range records {
				index := candidate.PreviousSize + uint64(offset)
				key := indexKey(index)
				intent := intents.Get(record.RequestID[:])
				if !bytes.Equal(entries.Get(key[:]), record.Wire) ||
					len(intent) != 8+32 || binary.BigEndian.Uint64(intent[:8]) != index {
					return ErrConflict
				}
			}
			return nil
		}
		if state.Size != candidate.PreviousSize || state.Root != candidate.PreviousRoot ||
			candidate.Size > j.maxEntries {
			return ErrConflict
		}
		frontier := append([]byte(nil), meta.Get(frontierKey)...)
		var root merkle.Hash
		var nodeWrites []nodeWrite
		for offset, record := range records {
			if intents.Get(record.RequestID[:]) != nil {
				return ErrConflict
			}
			var writes []nodeWrite
			root, writes = addToFrontier(state.Size+uint64(offset), frontier, record.Wire)
			nodeWrites = append(nodeWrites, writes...)
		}
		if root != candidate.Root {
			return ErrConflict
		}
		for offset, record := range records {
			index := state.Size + uint64(offset)
			key := indexKey(index)
			leaf := merkle.LeafHash(record.Wire)
			var intent [8 + 32]byte
			binary.BigEndian.PutUint64(intent[:8], index)
			copy(intent[8:], leaf[:])
			if err := entries.Put(key[:], record.Wire); err != nil {
				return err
			}
			if err := intents.Put(record.RequestID[:], intent[:]); err != nil {
				return err
			}
		}
		var sizeData [8]byte
		binary.BigEndian.PutUint64(sizeData[:], candidate.Size)
		for _, write := range []struct{ key, value []byte }{
			{frontierKey, frontier},
			{sizeKey, sizeData[:]},
			{rootKey, candidate.Root[:]},
		} {
			if err := meta.Put(write.key, write.value); err != nil {
				return err
			}
		}
		return saveNodes(nodes, nodeWrites)
	})
}

// Entry returns a copy of the exact wire entry at index.
func (j *Journal) Entry(index uint64) ([]byte, error) {
	if j == nil || j.db == nil {
		return nil, ErrCorrupt
	}
	var entry []byte
	err := j.db.View(func(tx *bbolt.Tx) error {
		key := indexKey(index)
		value := tx.Bucket(entriesBucket).Get(key[:])
		if value == nil {
			return fmt.Errorf("mtc ledger: entry %d missing", index)
		}
		entry = append([]byte(nil), value...)
		return nil
	})
	return entry, err
}
