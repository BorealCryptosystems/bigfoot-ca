// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package truststate preserves the high-water version of authenticated MTC
// trust updates in a restoration domain separate from the configuration.
package truststate

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrState = errors.New("mtc trust: state unavailable or inconsistent")
var ErrRollback = errors.New("mtc trust: update would roll back trust")
var ErrLimit = errors.New("mtc trust: configuration too large")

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

// Store uses two restoration domains with one nosql driver type. Restoring or
// deleting only one domain makes Snapshot fail closed.
type Store struct {
	mu       sync.Mutex
	config   domain
	anchor   domain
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

// Open uses the existing nosql bbolt driver for two local files. It refuses
// partial first boot or a missing restoration domain. Files are mode 0600 on
// Unix; the caller keeps the store open for the validator lifetime.
func Open(configPath, anchorPath, identity string, maxBytes int) (*Store, error) {
	configAbs, err := filepath.Abs(configPath)
	if err != nil {
		return nil, err
	}
	anchorAbs, err := filepath.Abs(anchorPath)
	if err != nil {
		return nil, err
	}
	if configAbs == anchorAbs || len(identity) == 0 ||
		len(identity) > 255 || maxBytes <= 0 ||
		maxBytes > database.MaxBoundedGetValueBytes-40 {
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
	config, err := nosql.New(nosql.BBoltDriver, configAbs)
	if err != nil {
		return nil, err
	}
	anchor, err := nosql.New(nosql.BBoltDriver, anchorAbs)
	if err != nil {
		return nil, errors.Join(err, config.Close())
	}
	store, err := openDatabases(config, anchor, identity, maxBytes,
		true, &configExists)
	if err != nil {
		return nil, errors.Join(err, anchor.Close(), config.Close())
	}
	return store, nil
}

// OpenWithDatabases borrows two already opened nosql stores of the same
// configured driver type. The trust table must already exist in both stores;
// this call performs no schema migration. Their owner closes them after
// Store.Close and configures independent backup and restoration domains.
// Owners wrapping a nosql handle must expose NoSQLDB() database.DB so that
// the storage boundary can check the actual driver and handle identity.
func OpenWithDatabases(config, anchor database.DB, identity string,
	maxBytes int,
) (*Store, error) {
	return openDatabases(config, anchor, identity, maxBytes,
		false, nil)
}

// OpenOwnedWithDatabases transfers closure of two pre-opened nosql handles to
// the Store on success. On failure the caller still owns and closes both
// handles. The trust table must exist in each independent restoration domain.
func OpenOwnedWithDatabases(config, anchor database.DB, identity string,
	maxBytes int,
) (*Store, error) {
	return openDatabases(config, anchor, identity, maxBytes,
		true, nil)
}

func openDatabases(config, anchor database.DB, identity string,
	maxBytes int, owned bool, expectedExisting *bool,
) (*Store, error) {
	if config == nil || anchor == nil || len(identity) == 0 ||
		len(identity) > 255 ||
		maxBytes <= 0 ||
		maxBytes > database.MaxBoundedGetValueBytes-40 {
		return nil, ErrState
	}
	if err := nosql.ValidateDistinctSameDriverHandles(config, anchor); err != nil {
		return nil, errors.Join(ErrState, err)
	}
	createTable := expectedExisting != nil && !*expectedExisting
	configDomain, err := newNoSQLDomain(config, maxBytes,
		owned, createTable)
	if err != nil {
		return nil, err
	}
	anchorDomain, err := newNoSQLDomain(anchor, maxBytes,
		owned, createTable)
	if err != nil {
		return nil, err
	}
	configIdentity, configFound, err := configDomain.read(trustIdentityKey, 255)
	if err != nil {
		return nil, err
	}
	anchorIdentity, anchorFound, err := anchorDomain.read(trustIdentityKey, 255)
	if err != nil || configFound != anchorFound ||
		expectedExisting != nil && configFound != *expectedExisting {
		return nil, ErrState
	}
	if configFound && (!bytes.Equal(configIdentity, []byte(identity)) ||
		!bytes.Equal(anchorIdentity, []byte(identity))) {
		return nil, ErrState
	}
	store := &Store{config: configDomain, anchor: anchorDomain,
		identity: identity, maxBytes: maxBytes}
	if err := store.initialize(configFound); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *Store) initialize(existing bool) error {
	for _, current := range []struct {
		store domain
		role  string
	}{
		{store: s.config, role: "configuration"},
		{store: s.anchor, role: "anchor"},
	} {
		if err := current.store.initialize(s.identity, current.role,
			existing); err != nil {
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
	var closeErr error
	if s.config != nil {
		closeErr = s.config.Close()
		s.config = nil
	}
	if s.anchor != nil {
		closeErr = errors.Join(closeErr, s.anchor.Close())
		s.anchor = nil
	}
	return closeErr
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
	return s.advanceCheckpoint(0, [32]byte{}, next, proof)
}

// AdvanceCheckpointForPolicy additionally compares the policy version and
// digest under the same lock as the checkpoint update. A verifier must not
// persist a checkpoint under a policy changed since signature verification.
// The previously accepted checkpoint remains untouched on a policy mismatch.
func (s *Store) AdvanceCheckpointForPolicy(version uint64, digest [32]byte,
	next Checkpoint, proof []merkle.Hash,
) error {
	if version == 0 {
		return ErrState
	}
	return s.advanceCheckpoint(version, digest, next, proof)
}

func (s *Store) advanceCheckpoint(version uint64, digest [32]byte,
	next Checkpoint, proof []merkle.Hash,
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
	if version != 0 && (config.Version != version || config.Digest != digest) {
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
		if err := writeCheckpoint(s.anchor, high, highFound, next); err != nil {
			return err
		}
	}
	if previousFound && previous == next {
		return nil
	}
	return writeCheckpoint(s.config, previous, previousFound, next)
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
	if err := writeRecordExpected(s.anchor, Snapshot{}, false,
		value, false); err != nil {
		return err
	}
	return writeRecordExpected(s.config, Snapshot{}, false, value, true)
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
		if err := writeRecordExpected(s.anchor, anchor, found,
			value, false); err != nil {
			return err
		}
	}
	return writeRecordExpected(s.config, prior, priorFound, value, true)
}
