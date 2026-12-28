// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cosign

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"sync"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var ErrView = errors.New("mtc cosign: view is inconsistent")

var viewMeta = []byte("meta")
var viewOrigin = []byte("origin")
var viewCurrent = []byte("current")
var viewPending = []byte("pending")
var viewLatestID = []byte("latest-id")
var viewSignature = []byte("signature")
var viewFencedMarker = []byte("fenced-view-v2")

const stateSize = 8 + 32
const pendingSize = 32 + 8 + 32 + 8 + 32

// GuardReader must address the independent guard service in operation. Direct
// store access is suitable only for unit tests, not an independent domain.
type GuardReader interface {
	Lookup(ctx context.Context, id [32]byte) (guard.Reservation, bool, error)
}

// View is the durable CA cosigner view. Its database must not be restored
// together with the journal or guard. The signer owns its private key outside
// this package; View stores only public statements and signatures.
type View struct {
	mu     sync.Mutex
	db     database.AtomicStore
	origin string
	signer *Signer
	guard  GuardReader
	fenced bool
}

func OpenView(path, origin string, signer *Signer, guardReader GuardReader) (*View, error) {
	if path == "" || signer == nil || guardReader == nil ||
		(checkpoint.State{Origin: origin, Root: merkle.EmptyHash()}).Validate() != nil {
		return nil, ErrView
	}
	db, err := openViewStore(path)
	if err != nil {
		return nil, err
	}
	v := &View{db: db, origin: origin, signer: signer, guard: guardReader}
	if err := v.write(func(tx database.WriteTransaction) error {
		meta, err := createViewTable(tx, viewMeta)
		if err != nil {
			return err
		}
		storedOrigin, storedOriginErr := viewRecord(tx, meta, viewOrigin)
		if storedOriginErr != nil {
			return storedOriginErr
		}
		if old := storedOrigin; old != nil {
			if !bytes.Equal(old, []byte(origin)) {
				return ErrView
			}
			_, err := readViewState(tx)
			storedMarker, storedMarkerErr := viewRecord(tx, meta, viewFencedMarker)
			if storedMarkerErr != nil {
				return storedMarkerErr
			}
			if marker := storedMarker; marker != nil {
				if !bytes.Equal(marker, []byte("v2")) {
					return ErrView
				}
				v.fenced = true
			}
			return err
		}
		if err := tx.Set(meta, viewOrigin, []byte(origin)); err != nil {
			return err
		}
		return tx.Set(meta, viewCurrent, encodeState(checkpoint.State{
			Origin: origin,
			Root:   merkle.EmptyHash(),
		}))
	}); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return v, nil
}

func (v *View) Close() error {
	if v == nil || v.db == nil {
		return nil
	}
	return v.db.Close()
}

func encodeState(s checkpoint.State) []byte {
	var data [stateSize]byte
	binary.BigEndian.PutUint64(data[:8], s.Size)
	copy(data[8:], s.Root[:])
	return data[:]
}

func readViewState(tx database.ReadTransaction) (checkpoint.State, error) {
	meta := viewMeta
	storedOrigin, storedOriginErr := viewRecord(tx, meta, viewOrigin)
	if storedOriginErr != nil {
		return checkpoint.State{}, storedOriginErr
	}
	storedState, storedStateErr := viewRecord(tx, meta, viewCurrent)
	if storedStateErr != nil {
		return checkpoint.State{}, storedStateErr
	}
	return decodeViewState(string(storedOrigin),
		storedState)
}

func decodeViewState(origin string, data []byte) (checkpoint.State, error) {
	if len(data) != stateSize {
		return checkpoint.State{}, ErrView
	}
	state := checkpoint.State{
		Origin: origin,
		Size:   binary.BigEndian.Uint64(data[:8]),
	}
	copy(state.Root[:], data[8:])
	if err := state.Validate(); err != nil {
		return checkpoint.State{}, ErrView
	}
	return state, nil
}

func encodePending(id [32]byte, c checkpoint.Candidate) []byte {
	var data [pendingSize]byte
	copy(data[:32], id[:])
	binary.BigEndian.PutUint64(data[32:40], c.Size)
	copy(data[40:72], c.Root[:])
	binary.BigEndian.PutUint64(data[72:80], c.PreviousSize)
	copy(data[80:112], c.PreviousRoot[:])
	return data[:]
}

func matchesPending(data []byte, id [32]byte, c checkpoint.Candidate) bool {
	return len(data) == pendingSize && bytes.Equal(data, encodePending(id, c))
}

func (v *View) State() (checkpoint.State, bool, error) {
	if v == nil || v.db == nil {
		return checkpoint.State{}, false, ErrView
	}
	var state checkpoint.State
	var pending bool
	err := v.read(func(tx database.ReadTransaction) error {
		meta := viewMeta
		var err error
		state, err = readViewState(tx)
		if err != nil {
			return err
		}
		storedPending, storedPendingErr := viewRecord(tx, meta, viewPending)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		pending = storedPending != nil
		return nil
	})
	return state, pending, err
}

func (v *View) LatestSignature() (checkpoint.State, Signature, bool, error) {
	if v == nil || v.db == nil || v.signer == nil {
		return checkpoint.State{}, Signature{}, false, ErrView
	}
	var state checkpoint.State
	var signature Signature
	var found bool
	err := v.read(func(tx database.ReadTransaction) error {
		meta := viewMeta
		var err error
		state, err = readViewState(tx)
		if err != nil {
			return err
		}
		if state.Size == 0 {
			return nil
		}
		signature.Name = v.signer.name
		storedSignature, storedSignatureErr := viewRecord(tx, meta, viewSignature)
		if storedSignatureErr != nil {
			return storedSignatureErr
		}
		data := storedSignature
		storedID, storedIDErr := viewRecord(tx, meta, viewLatestID)
		if storedIDErr != nil {
			return storedIDErr
		}
		if len(storedID) != 32 || len(data) != 8+2420 {
			return ErrView
		}
		signature.Timestamp = binary.BigEndian.Uint64(data[:8])
		signature.Bytes = append([]byte(nil), data[8:]...)
		found = true
		return nil
	})
	if err == nil && found {
		err = Verify(v.signer.public, signature, v.origin, 0, state.Size, state.Root)
	}
	return state, signature, found, err
}

// SignCheckpoint first checks the independent durable reservation, then
// persists the exact signing intent. A failed or lost signing response leaves
// that intent pending; only the same candidate can be retried.
func (v *View) SignCheckpoint(ctx context.Context, id [32]byte, c checkpoint.Candidate,
	proof []merkle.Hash, timestamp uint64,
) (Signature, error) {
	if v == nil || v.db == nil || v.signer == nil || v.guard == nil ||
		v.fenced || ctx == nil || id == [32]byte{} ||
		c.Origin != v.origin || c.Validate() != nil || ctx.Err() != nil {
		return Signature{}, ErrView
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.signCheckpoint(ctx, id, c, proof, timestamp)
}

// signCheckpoint is called only while v.mu is held. The SQL-fenced path
// keeps the same mutex across its one-shot claim and this local mutation.
func (v *View) signCheckpoint(ctx context.Context, id [32]byte,
	c checkpoint.Candidate, proof []merkle.Hash,
	timestamp uint64,
) (Signature, error) {
	reservation, ok, err := v.guard.Lookup(ctx, id)
	if err != nil || !ok || reservation.Candidate != c {
		return Signature{}, ErrView
	}
	var prior Signature
	var alreadySigned bool
	err = v.write(func(tx database.WriteTransaction) error {
		meta := viewMeta
		current, err := readViewState(tx)
		if err != nil {
			return err
		}
		storedID, storedIDErr := viewRecord(tx, meta, viewLatestID)
		if storedIDErr != nil {
			return storedIDErr
		}
		if bytes.Equal(storedID, id[:]) {
			if current != c.State {
				return ErrView
			}
			storedSignature, storedSignatureErr := viewRecord(tx, meta, viewSignature)
			if storedSignatureErr != nil {
				return storedSignatureErr
			}
			data := storedSignature
			if len(data) != 8+2420 {
				return ErrView
			}
			prior = Signature{
				Name:      v.signer.name,
				Timestamp: binary.BigEndian.Uint64(data[:8]),
				Bytes:     append([]byte(nil), data[8:]...),
			}
			alreadySigned = true
			return nil
		}
		if current.Size != c.PreviousSize || current.Root != c.PreviousRoot {
			return ErrView
		}
		if current.Size == 0 {
			if len(proof) != 0 {
				return ErrView
			}
		} else if !merkle.VerifyConsistency(c.Size, 0, current.Size,
			proof, current.Root, c.Root) {
			return ErrView
		}
		storedPending, storedPendingErr := viewRecord(tx, meta, viewPending)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if pending := storedPending; pending != nil {
			if !matchesPending(pending, id, c) {
				return ErrView
			}
			return nil
		}
		return tx.Set(meta, viewPending, encodePending(id, c))
	})
	if err != nil {
		return Signature{}, err
	}
	if alreadySigned {
		return prior, nil
	}
	signature, err := v.signer.Sign(v.origin, timestamp, 0, c.Size, c.Root)
	if err != nil {
		return Signature{}, err
	}
	err = v.write(func(tx database.WriteTransaction) error {
		meta := viewMeta
		storedPending, storedPendingErr := viewRecord(tx, meta, viewPending)
		if storedPendingErr != nil {
			return storedPendingErr
		}
		if !matchesPending(storedPending, id, c) {
			return ErrView
		}
		var data [8 + 2420]byte
		binary.BigEndian.PutUint64(data[:8], signature.Timestamp)
		copy(data[8:], signature.Bytes)
		if err := tx.Set(meta, viewSignature, data[:]); err != nil {
			return err
		}
		if err := tx.Set(meta, viewLatestID, id[:]); err != nil {
			return err
		}
		if err := tx.Set(meta, viewCurrent, encodeState(c.State)); err != nil {
			return err
		}
		return tx.Del(meta, viewPending)
	})
	if err != nil {
		return Signature{}, err
	}
	return signature, nil
}
