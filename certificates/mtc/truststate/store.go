// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package truststate preserves the high-water version of authenticated MTC
// trust updates in a restoration domain separate from the configuration.
package truststate

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.etcd.io/bbolt"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrState = errors.New("mtc trust: state unavailable or inconsistent")
var ErrRollback = errors.New("mtc trust: update would roll back trust")
var ErrLimit = errors.New("mtc trust: configuration too large")

var stateBucket = []byte("state")
var identityKey = []byte("identity")
var versionKey = []byte("version")
var digestKey = []byte("digest")
var payloadKey = []byte("payload")
var checkpointKey = []byte("checkpoint")

// Checkpoint is the last cosigned tree state admitted by this relying party.
type Checkpoint struct {
	Size uint64
	Root merkle.Hash
}

// Snapshot contains a copy of the exact validated configuration bytes.
// Version and Digest bind those bytes to the independent high-water store.
type Snapshot struct {
	Version uint64
	Digest  [32]byte
	Payload []byte
}

// Validator must parse and validate the complete application trust policy.
// It is called before any high-water transition. A nil validator is refused.
type Validator func([]byte) error

// Store owns two bbolt files in distinct restoration domains. Restoring or
// deleting only one file makes Snapshot fail closed. It performs no network
// access and creates no background process.
type Store struct {
	mu       sync.Mutex
	config   *bbolt.DB
	anchor   *bbolt.DB
	identity string
	maxBytes int
}

// Identity returns the immutable CA/log binding configured at first open.
func (s *Store) Identity() string {
	if s == nil {
		return ""
	}
	return s.identity
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// Open refuses a partial first boot or a missing restoration domain. The
// caller supplies an identity bound to CA ID and log number, and keeps this
// store open for the validator lifetime. Files are mode 0600 on Unix.
func Open(configPath, anchorPath, identity string, maxBytes int) (*Store, error) {
	configAbs, err := filepath.Abs(configPath)
	if err != nil {
		return nil, err
	}
	anchorAbs, err := filepath.Abs(anchorPath)
	if err != nil {
		return nil, err
	}
	if configAbs == anchorAbs || identity == "" || maxBytes <= 0 {
		return nil, ErrState
	}
	configExists, err := fileExists(configAbs)
	if err != nil {
		return nil, err
	}
	anchorExists, err := fileExists(anchorAbs)
	if err != nil {
		return nil, err
	}
	if configExists != anchorExists {
		return nil, ErrState
	}
	config, err := bbolt.Open(configAbs, 0600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	anchor, err := bbolt.Open(anchorAbs, 0600, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		_ = config.Close()
		return nil, err
	}
	store := &Store{config: config, anchor: anchor, identity: identity,
		maxBytes: maxBytes}
	if err := store.initialize(configExists); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) initialize(existing bool) error {
	for _, db := range []*bbolt.DB{s.config, s.anchor} {
		if err := db.Update(func(tx *bbolt.Tx) error {
			bucket, err := tx.CreateBucketIfNotExists(stateBucket)
			if err != nil {
				return err
			}
			if prior := bucket.Get(identityKey); prior != nil {
				if string(prior) != s.identity {
					return ErrState
				}
				return nil
			}
			if existing {
				return ErrState
			}
			return bucket.Put(identityKey, []byte(s.identity))
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var first error
	if s.config != nil {
		first = s.config.Close()
		s.config = nil
	}
	if s.anchor != nil {
		if err := s.anchor.Close(); first == nil {
			first = err
		}
		s.anchor = nil
	}
	return first
}

func readRecord(db *bbolt.DB, maxBytes int, payload bool) (Snapshot, bool, error) {
	var snapshot Snapshot
	var found bool
	err := db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(stateBucket)
		version := bucket.Get(versionKey)
		if version == nil {
			if bucket.Get(digestKey) != nil || bucket.Get(payloadKey) != nil {
				return ErrState
			}
			return nil
		}
		if len(version) != 8 || len(bucket.Get(digestKey)) != 32 {
			return ErrState
		}
		snapshot.Version = binary.BigEndian.Uint64(version)
		copy(snapshot.Digest[:], bucket.Get(digestKey))
		if snapshot.Version == 0 {
			return ErrState
		}
		if payload {
			data := bucket.Get(payloadKey)
			if len(data) == 0 || len(data) > maxBytes ||
				sha256.Sum256(data) != snapshot.Digest {
				return ErrState
			}
			snapshot.Payload = append([]byte(nil), data...)
		} else if bucket.Get(payloadKey) != nil {
			return ErrState
		}
		found = true
		return nil
	})
	return snapshot, found, err
}

func readCheckpoint(db *bbolt.DB) (Checkpoint, bool, error) {
	var result Checkpoint
	var found bool
	err := db.View(func(tx *bbolt.Tx) error {
		data := tx.Bucket(stateBucket).Get(checkpointKey)
		if data == nil {
			return nil
		}
		if len(data) != 40 {
			return ErrState
		}
		result.Size = binary.BigEndian.Uint64(data[:8])
		copy(result.Root[:], data[8:])
		if result.Size == 0 || result.Size > merkle.MaxTreeSize {
			return ErrState
		}
		found = true
		return nil
	})
	return result, found, err
}

func writeCheckpoint(db *bbolt.DB, value Checkpoint) error {
	var data [40]byte
	binary.BigEndian.PutUint64(data[:8], value.Size)
	copy(data[8:], value.Root[:])
	return db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(stateBucket).Put(checkpointKey, data[:])
	})
}

func (s *Store) consistentCheckpoint() (Checkpoint, bool, error) {
	config, configFound, err := readCheckpoint(s.config)
	if err != nil {
		return Checkpoint{}, false, err
	}
	anchor, anchorFound, err := readCheckpoint(s.anchor)
	if err != nil || configFound != anchorFound ||
		configFound && config != anchor {
		return Checkpoint{}, false, ErrState
	}
	return config, configFound, nil
}

// Checkpoint returns the durable high-water tree state. A partial update or
// single-domain restoration fails closed. A first use has no checkpoint.
func (s *Store) Checkpoint() (Checkpoint, bool, error) {
	if s == nil {
		return Checkpoint{}, false, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config == nil || s.anchor == nil {
		return Checkpoint{}, false, ErrState
	}
	return s.consistentCheckpoint()
}

// AdvanceCheckpoint persists a previously verified CA-and-mirror checkpoint.
// The Merkle consistency proof links a prior accepted tree to this state.
// A crash after the anchor write may be completed only by replaying the same
// checkpoint with a valid proof from the older config state.
func (s *Store) AdvanceCheckpoint(next Checkpoint,
	proof []merkle.Hash,
) error {
	if s == nil || next.Size == 0 || next.Size > merkle.MaxTreeSize ||
		len(proof) > 96 {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config == nil || s.anchor == nil {
		return ErrState
	}
	config, configFound, err := readRecord(s.config, s.maxBytes, true)
	if err != nil || !configFound {
		return ErrState
	}
	anchor, anchorFound, err := readRecord(s.anchor, s.maxBytes, false)
	if err != nil || !anchorFound || config.Version != anchor.Version ||
		config.Digest != anchor.Digest {
		return ErrState
	}
	previous, previousFound, err := readCheckpoint(s.config)
	if err != nil {
		return err
	}
	high, highFound, err := readCheckpoint(s.anchor)
	if err != nil || previousFound && !highFound ||
		previousFound && highFound && previous.Size > high.Size {
		return ErrState
	}
	if highFound && (next.Size < high.Size ||
		next.Size == high.Size && next.Root != high.Root) {
		return ErrRollback
	}
	if previousFound {
		if next.Size == previous.Size {
			if next.Root != previous.Root || len(proof) != 0 {
				return ErrRollback
			}
		} else if next.Size < previous.Size ||
			!merkle.VerifyConsistency(next.Size, 0, previous.Size,
				proof, previous.Root, next.Root) {
			return ErrRollback
		}
	} else if len(proof) != 0 {
		return ErrState
	}
	if highFound && high != next &&
		(!previousFound || high != previous) {
		return ErrState
	}
	if !highFound || high != next {
		if err := writeCheckpoint(s.anchor, next); err != nil {
			return err
		}
	}
	if previousFound && previous == next {
		return nil
	}
	return writeCheckpoint(s.config, next)
}

func writeRecord(db *bbolt.DB, value Snapshot, payload bool) error {
	return db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(stateBucket)
		var version [8]byte
		binary.BigEndian.PutUint64(version[:], value.Version)
		if err := bucket.Put(versionKey, version[:]); err != nil {
			return err
		}
		if err := bucket.Put(digestKey, value.Digest[:]); err != nil {
			return err
		}
		if payload {
			return bucket.Put(payloadKey, value.Payload)
		}
		return nil
	})
}

// Snapshot returns only when the independent high-water record and exact
// configuration agree. A crash between their writes leaves the store closed
// to readers until the same authenticated update is replayed.
func (s *Store) Snapshot() (Snapshot, error) {
	if s == nil {
		return Snapshot{}, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config == nil || s.anchor == nil {
		return Snapshot{}, ErrState
	}
	config, configFound, err := readRecord(s.config, s.maxBytes, true)
	if err != nil {
		return Snapshot{}, err
	}
	anchor, anchorFound, err := readRecord(s.anchor, s.maxBytes, false)
	if err != nil || !configFound || !anchorFound ||
		config.Version != anchor.Version || config.Digest != anchor.Digest {
		return Snapshot{}, ErrState
	}
	if _, _, err := s.consistentCheckpoint(); err != nil {
		return Snapshot{}, err
	}
	return config, nil
}

// Bootstrap is a deliberate first-boot action. The operator supplies the
// exact expected digest from an independent trusted source; a network reply
// alone cannot initialize a new trust domain. A lost anchor cannot bootstrap
// while the config file exists.
func (s *Store) Bootstrap(version uint64, expected [32]byte,
	config []byte, validate Validator,
) error {
	if s == nil || version == 0 || validate == nil || len(config) == 0 {
		return ErrState
	}
	if len(config) > s.maxBytes || sha256.Sum256(config) != expected ||
		validate(config) != nil {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config == nil || s.anchor == nil {
		return ErrState
	}
	if _, found, err := readRecord(s.anchor, s.maxBytes, false); err != nil || found {
		return ErrState
	}
	if _, found, err := readRecord(s.config, s.maxBytes, true); err != nil || found {
		return ErrState
	}
	value := Snapshot{Version: version, Digest: expected,
		Payload: append([]byte(nil), config...)}
	if err := writeRecord(s.anchor, value, false); err != nil {
		return err
	}
	return writeRecord(s.config, value, true)
}

// ApplyAuthenticated accepts bytes only after an independently authenticated
// channel has verified the update principal and the caller has validated the
// complete trust policy. A replay at the current version is idempotent only
// for the exact same digest. Anchor persistence precedes config persistence.
func (s *Store) ApplyAuthenticated(version uint64, config []byte,
	validate Validator,
) error {
	if s == nil || version == 0 || validate == nil || len(config) == 0 {
		return ErrLimit
	}
	if len(config) > s.maxBytes {
		return ErrLimit
	}
	if err := validate(config); err != nil {
		return err
	}
	digest := sha256.Sum256(config)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config == nil || s.anchor == nil {
		return ErrState
	}
	anchor, found, err := readRecord(s.anchor, s.maxBytes, false)
	if err != nil || !found {
		return ErrState
	}
	prior, priorFound, err := readRecord(s.config, s.maxBytes, true)
	if err != nil || !priorFound || prior.Version > anchor.Version ||
		prior.Version == anchor.Version && prior.Digest != anchor.Digest {
		return ErrState
	}
	if version < anchor.Version || version == anchor.Version && digest != anchor.Digest {
		return ErrRollback
	}
	if version == anchor.Version && prior.Version == version && prior.Digest == digest {
		return nil
	}
	value := Snapshot{Version: version, Digest: digest,
		Payload: append([]byte(nil), config...)}
	if version > anchor.Version {
		if err := writeRecord(s.anchor, value, false); err != nil {
			return err
		}
	}
	return writeRecord(s.config, value, true)
}
