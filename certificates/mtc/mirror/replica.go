// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package mirror holds an independent copy of an MTC issuance log. It never
// cosigns a checkpoint until the CA signature and exact entries are verified
// and the entries are durable in its own log.
package mirror

import (
	"bytes"
	"encoding/binary"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrReplica = errors.New("mtc mirror: inconsistent checkpoint or entries")

var metaBucket = []byte("meta")
var originKey = []byte("origin")
var currentKey = []byte("current")
var pendingKey = []byte("pending")
var caSignatureKey = []byte("ca-signature")
var mirrorSignatureKey = []byte("mirror-signature")
var checkpointsBucket = []byte("checkpoints")

const stateBytes = 8 + 32
const signatureBytes = 8 + mldsa.MLDSA44SignatureSize
const pendingBytes = 8 + 32 + 8 + 32 + signatureBytes

func sizeKey(size uint64) [8]byte {
	var key [8]byte
	binary.BigEndian.PutUint64(key[:], size)
	return key
}

// Replica uses two files in one mirror restoration domain. Neither may share
// a path with the CA journal, CA view, or continuity guard.
type Replica struct {
	mu         sync.Mutex
	refresh    *localAttestation
	log        *ledger.Journal
	state      database.AtomicStore
	origin     string
	caName     string
	caPublic   *mldsa.PublicKey
	signer     *cosign.Signer
	publicName string
	publicKey  *mldsa.PublicKey
	readOnly   bool
	maxBatch   int
	family     *Family
	number     uint16
}

func Open(logPath, statePath, origin, caName string, caPublic *mldsa.PublicKey,
	signer *cosign.Signer, maxEntries uint64, maxBatch int,
) (*Replica, error) {
	if signer == nil {
		return nil, ErrReplica
	}
	return openReplica(logPath, statePath, origin, caName, caPublic, signer,
		maxEntries, maxBatch, signer.PublicName(), signer.Public())
}

func openReplica(logPath, statePath, origin, caName string, caPublic *mldsa.PublicKey,
	signer *cosign.Signer, maxEntries uint64, maxBatch int,
	admittedName string, admittedPublic *mldsa.PublicKey,
) (*Replica, error) {
	if logPath == "" || statePath == "" || filepath.Clean(logPath) == filepath.Clean(statePath) ||
		!mldsa.Supported || caPublic == nil ||
		caPublic.Parameters().String() != "ML-DSA-44" || signer == nil ||
		bytes.Equal(caPublic.Bytes(), signer.Public().Bytes()) ||
		maxBatch <= 0 || maxEntries == 0 || uint64(maxBatch) > maxEntries {
		return nil, ErrReplica
	}
	log, err := ledger.Open(logPath, origin, maxEntries)
	if err != nil {
		return nil, err
	}
	db, err := openMirrorStore(statePath)
	if err != nil {
		return nil, errors.Join(err, log.Close())
	}
	r := &Replica{
		log: log, state: db, origin: origin, caName: caName,
		caPublic: caPublic, signer: signer, maxBatch: maxBatch,
	}
	if err := r.write(func(tx database.WriteTransaction) error {
		present, err := tx.TableExists(logstore.LayoutTable())
		if err != nil || present {
			return errors.Join(ErrReplica, err)
		}
		meta, err := createMirrorTable(tx, metaBucket)
		if err != nil {
			return err
		}
		if _, err := createMirrorTable(tx, checkpointsBucket); err != nil {
			return err
		}
		if err := effect.InitTransaction(tx); err != nil {
			return err
		}
		storedOrigin, storedOriginErr := mirrorRecord(tx, meta, originKey)
		if storedOriginErr != nil {
			return storedOriginErr
		}
		if old := storedOrigin; old != nil {
			if !bytes.Equal(old, []byte(origin)) {
				return ErrReplica
			}
			if err := checkActiveSigner(tx, admittedName, admittedPublic); err != nil {
				return err
			}
			current, err := readState(tx, origin)
			if err != nil {
				return err
			}
			if current.Size != 0 {
				key := sizeKey(current.Size)
				checkpoints := checkpointsBucket
				storedRoot, storedRootErr := mirrorRecord(tx, checkpoints, key[:])
				if storedRootErr != nil {
					return storedRootErr
				}
				if oldRoot := storedRoot; oldRoot != nil {
					if !bytes.Equal(oldRoot, current.Root[:]) {
						return ErrReplica
					}
					return nil
				}
				return tx.Set(checkpoints, key[:], current.Root[:])
			}
			return nil
		}
		if err := tx.Set(meta, originKey, []byte(origin)); err != nil {
			return err
		}
		return tx.Set(meta, currentKey, encodeState(checkpoint.State{
			Origin: origin, Root: merkle.EmptyHash(),
		}))
	}); err != nil {
		return nil, errors.Join(err, db.Close(), log.Close())
	}
	return r, nil
}

func (r *Replica) Close() error {
	if r == nil {
		return nil
	}
	var err error
	if r.state != nil {
		err = r.state.Close()
	}
	if r.log != nil {
		err = errors.Join(err, r.log.Close())
	}
	return err
}

func encodeState(s checkpoint.State) []byte {
	var data [stateBytes]byte
	binary.BigEndian.PutUint64(data[:8], s.Size)
	copy(data[8:], s.Root[:])
	return data[:]
}

func readState(tx database.ReadTransaction, origin string) (checkpoint.State, error) {
	storedState, storedStateErr := mirrorRecord(tx, metaBucket, currentKey)
	if storedStateErr != nil {
		return checkpoint.State{}, storedStateErr
	}
	data := storedState
	if len(data) != stateBytes {
		return checkpoint.State{}, ledger.ErrCorrupt
	}
	result := checkpoint.State{Origin: origin, Size: binary.BigEndian.Uint64(data[:8])}
	copy(result.Root[:], data[8:])
	if result.Validate() != nil {
		return checkpoint.State{}, ledger.ErrCorrupt
	}
	return result, nil
}

func encodeSignature(sig cosign.Signature) []byte {
	var data [signatureBytes]byte
	binary.BigEndian.PutUint64(data[:8], sig.Timestamp)
	copy(data[8:], sig.Bytes)
	return data[:]
}

func decodeSignature(name string, data []byte) (cosign.Signature, error) {
	if len(data) != signatureBytes {
		return cosign.Signature{}, ErrReplica
	}
	return cosign.Signature{
		Name: name, Timestamp: binary.BigEndian.Uint64(data[:8]),
		Bytes: append([]byte(nil), data[8:]...),
	}, nil
}

func (r *Replica) signCheckpoint(c checkpoint.Candidate) (cosign.Signature, error) {
	seconds := time.Now().Unix()
	if seconds <= 0 {
		return cosign.Signature{}, ErrReplica
	}
	return r.signer.Sign(r.origin, uint64(seconds), 0, c.Size, c.Root)
}

func encodePending(c checkpoint.Candidate, sig cosign.Signature) []byte {
	var data [pendingBytes]byte
	binary.BigEndian.PutUint64(data[:8], c.Size)
	copy(data[8:40], c.Root[:])
	binary.BigEndian.PutUint64(data[40:48], c.PreviousSize)
	copy(data[48:80], c.PreviousRoot[:])
	copy(data[80:], encodeSignature(sig))
	return data[:]
}

func (r *Replica) State() (checkpoint.State, error) {
	if r == nil || r.state == nil || r.log == nil {
		return checkpoint.State{}, ErrReplica
	}
	var state checkpoint.State
	err := r.read(func(tx database.ReadTransaction) error {
		var err error
		state, err = readState(tx, r.origin)
		return err
	})
	if err != nil {
		return checkpoint.State{}, err
	}
	root, err := r.log.RootAt(state.Size)
	if err != nil {
		return checkpoint.State{}, err
	}
	if root != state.Root {
		return checkpoint.State{}, ledger.ErrCorrupt
	}
	return state, err
}

func (r *Replica) LatestSignature() (checkpoint.State, cosign.Signature, bool, error) {
	if r == nil || r.state == nil || r.log == nil || r.mirrorPublic() == nil {
		return checkpoint.State{}, cosign.Signature{}, false, ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	verified, err := r.State()
	if err != nil {
		return checkpoint.State{}, cosign.Signature{}, false, err
	}
	var state checkpoint.State
	var signature cosign.Signature
	var found bool
	err = r.read(func(tx database.ReadTransaction) error {
		meta := metaBucket
		var err error
		state, err = readState(tx, r.origin)
		if err != nil || state.Size == 0 {
			return err
		}
		storedMirrorSignature, storedMirrorSignatureErr := mirrorRecord(tx, meta, mirrorSignatureKey)
		if storedMirrorSignatureErr != nil {
			return storedMirrorSignatureErr
		}
		signature, err = decodeSignature(r.mirrorName(), storedMirrorSignature)
		found = err == nil
		return err
	})
	if err == nil && state != verified {
		return checkpoint.State{}, cosign.Signature{}, false, ErrReplica
	}
	if err == nil && found {
		err = cosign.Verify(r.mirrorPublic(), signature, r.origin, 0, state.Size, state.Root)
	}
	return state, signature, found, err
}

// Apply authenticates a CA checkpoint and an entire bounded entry interval.
// A pending checkpoint is durable before entries are committed, allowing a
// restart to resume the exact same checkpoint. No signature leaves this
// method until all entries have been committed and the mirror view is durable.
func (r *Replica) Apply(c checkpoint.Candidate, records []ledger.Record,
	proof []merkle.Hash, caSignature cosign.Signature,
) (cosign.Signature, error) {
	return r.apply(c, records, proof, caSignature, false)
}

func (r *Replica) apply(c checkpoint.Candidate, records []ledger.Record,
	proof []merkle.Hash, caSignature cosign.Signature, fenced bool,
) (cosign.Signature, error) {
	if r == nil {
		return cosign.Signature{}, ErrReplica
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r == nil || r.state == nil || r.log == nil || r.signer == nil || r.readOnly || c.Origin != r.origin ||
		c.Validate() != nil || len(records) == 0 || len(records) > r.maxBatch ||
		caSignature.Name != r.caName ||
		cosign.Verify(r.caPublic, caSignature, r.origin, 0, c.Size, c.Root) != nil {
		return cosign.Signature{}, ErrReplica
	}
	var replay cosign.Signature
	var signed bool
	err := r.write(func(tx database.WriteTransaction) error {
		meta := metaBucket
		if err := checkMirrorMode(tx, fenced); err != nil {
			return err
		}
		current, err := readState(tx, r.origin)
		if err != nil {
			return err
		}
		if current == c.State {
			storedMirrorSignature, storedMirrorSignatureErr := mirrorRecord(tx, meta, mirrorSignatureKey)
			if storedMirrorSignatureErr != nil {
				return storedMirrorSignatureErr
			}
			replay, err = decodeSignature(r.signer.PublicName(), storedMirrorSignature)
			signed = err == nil
			return err
		}
		if current.Size != c.PreviousSize || current.Root != c.PreviousRoot {
			return ErrReplica
		}
		if current.Size == 0 {
			if len(proof) != 0 {
				return ErrReplica
			}
		} else if !merkle.VerifyConsistency(c.Size, 0, current.Size,
			proof, current.Root, c.Root) {
			return ErrReplica
		}
		pending := encodePending(c, caSignature)
		storedPending, storedPendingErr := mirrorRecord(tx, meta, pendingKey)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if old := storedPending; old != nil {
			if !bytes.Equal(old, pending) {
				return ErrReplica
			}
			return nil
		}
		return tx.Set(meta, pendingKey, pending)
	})
	if err != nil {
		return cosign.Signature{}, err
	}
	if signed {
		if err := r.log.AppendBatch(records, c); err != nil {
			return cosign.Signature{}, err
		}
		return replay, nil
	}
	if err := r.log.AppendBatch(records, c); err != nil {
		return cosign.Signature{}, err
	}
	signature, err := r.signCheckpoint(c)
	if err != nil {
		return cosign.Signature{}, err
	}
	err = r.write(func(tx database.WriteTransaction) error {
		meta := metaBucket
		storedPending, storedPendingErr := mirrorRecord(tx, meta, pendingKey)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if !bytes.Equal(storedPending, encodePending(c, caSignature)) {
			return ErrReplica
		}
		if err := tx.Set(meta, caSignatureKey, encodeSignature(caSignature)); err != nil {
			return err
		}
		if err := tx.Set(meta, mirrorSignatureKey, encodeSignature(signature)); err != nil {
			return err
		}
		if err := tx.Set(meta, currentKey, encodeState(c.State)); err != nil {
			return err
		}
		key := sizeKey(c.Size)
		checkpoints := checkpointsBucket
		storedRoot, storedRootErr := mirrorRecord(tx, checkpoints, key[:])
		if storedRootErr != nil {
			return storedRootErr
		}
		if oldRoot := storedRoot; oldRoot != nil &&
			!bytes.Equal(oldRoot, c.Root[:]) {
			return ErrReplica
		}
		if err := tx.Set(checkpoints, key[:], c.Root[:]); err != nil {
			return err
		}
		return tx.Del(meta, pendingKey)
	})
	if err != nil {
		return cosign.Signature{}, err
	}
	return signature, nil
}
