// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

// Family owns the two local mirror files for a bounded sequence of logs.
// Only mutations share its mutex. Historical reads borrow independent views
// without a private signer and do not wait for the current log's signer.
// It does not manage other processes. The private RPC mode is immutable.
type Family struct {
	mu          sync.Mutex
	publicMu    sync.Mutex
	logs        database.AtomicStore
	state       database.AtomicStore
	layout      logstore.Layout
	firstOrigin string
	caName      string
	caPublic    *mldsa.PublicKey
	signer      *cosign.Signer
	maxBatch    int
	identity    [32]byte
	domain      []byte
	active      *Replica
	activeLog   uint16
	fenced      bool
}

// Version four adds family-wide immutable signer bindings.
// Earlier development layouts are refused rather than modified on open.
const mirrorFamilyFormat = 4

// OpenFamily opens a local mirror family starting at log one. Existing
// single-log files are refused, including empty files with a legacy schema.
// Changing the configured mirror key is not an implicit key rotation.
func OpenFamily(logPath, statePath, firstOrigin, caName string, caPublic *mldsa.PublicKey,
	signer *cosign.Signer, last uint16, maxEntries uint64, maxBatch int,
) (*Family, error) {
	return openFamily(logPath, statePath, firstOrigin, caName, caPublic, signer,
		last, maxEntries, maxBatch, familyOpenRuntime)
}

func openFamily(logPath, statePath, firstOrigin, caName string, caPublic *mldsa.PublicKey,
	signer *cosign.Signer, last uint16, maxEntries uint64, maxBatch int, mode familyOpenMode,
) (*Family, error) {
	return openFamilyProtocol(logPath, statePath, firstOrigin, caName, caPublic, signer,
		last, maxEntries, maxBatch, mode, false)
}

// OpenFencedFamily opens a new family using the existing v2 private protocol.
// Local-protocol stores are refused rather than converted. Receipts are
// selected by log while owner generations remain common to the family.
func OpenFencedFamily(logPath, statePath, firstOrigin, caName string, caPublic *mldsa.PublicKey,
	signer *cosign.Signer, last uint16, maxEntries uint64, maxBatch int,
) (*Family, error) {
	return openFamilyProtocol(logPath, statePath, firstOrigin, caName, caPublic, signer,
		last, maxEntries, maxBatch, familyOpenRuntime, true)
}

func openFamilyProtocol(logPath, statePath, firstOrigin, caName string, caPublic *mldsa.PublicKey,
	signer *cosign.Signer, last uint16, maxEntries uint64, maxBatch int, mode familyOpenMode, fenced bool,
) (*Family, error) {
	if logPath == "" || statePath == "" || filepath.Clean(logPath) == filepath.Clean(statePath) ||
		!strings.HasSuffix(firstOrigin, ".1") || last <= 1 ||
		maxEntries == 0 || maxEntries > merkle.MaxTreeSize || maxBatch <= 0 || uint64(maxBatch) > maxEntries ||
		caPublic == nil || caPublic.Parameters().String() != "ML-DSA-44" ||
		mode > familyOpenInspect || mode != familyOpenInspect && signer == nil ||
		signer != nil && bytes.Equal(caPublic.Bytes(), signer.Public().Bytes()) ||
		(checkpoint.State{Origin: firstOrigin, Root: merkle.EmptyHash()}).Validate() != nil {
		return nil, ErrReplica
	}
	// Validate the public CA name without signing or trusting an input proof.
	if _, err := cosign.Message(caName, firstOrigin, 1, 0, 1, merkle.EmptyHash()); err != nil {
		return nil, err
	}
	f := &Family{
		layout:      logstore.Layout{First: 1, Last: last, Capacity: maxEntries},
		firstOrigin: firstOrigin,
		caName:      caName,
		caPublic:    caPublic,
		signer:      signer,
		maxBatch:    maxBatch,
		fenced:      fenced,
	}
	encoded, err := json.Marshal(struct {
		Format uint8
		Origin string
		CA     string
		Public []byte
		Batch  int
	}{
		Format: mirrorFamilyFormat,
		Origin: firstOrigin,
		CA:     caName,
		Public: caPublic.Bytes(),
		Batch:  maxBatch,
	})
	if err != nil {
		return nil, err
	}
	f.identity = sha256.Sum256(encoded)
	f.logs, err = openFamilyStore(logPath, mode)
	if err != nil {
		return nil, err
	}
	f.state, err = openFamilyStore(statePath, mode)
	if err != nil {
		return nil, errors.Join(err, f.logs.Close())
	}
	if mode != familyOpenRuntime {
		if err := f.readStoredProtocol(); err != nil {
			return nil, errors.Join(err, f.Close())
		}
	}
	if f.fenced {
		f.identity = sha256.Sum256(append(encoded, 0, 2))
	}
	if err = f.initialize(mode); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func (f *Family) origin(number uint16) string {
	return strings.TrimSuffix(f.firstOrigin, ".1") + "." + strconv.FormatUint(uint64(number), 10)
}

// Log selects a configured log. Selection and reads never initialize a log.
// Future State/LatestSignature return only the empty logical genesis; other
// reads require an existing log. Only an authenticated Apply can advance it.
func (f *Family) Log(number uint16) (*FamilyLog, error) {
	if f == nil || f.state == nil || number < f.layout.First || number > f.layout.Last {
		return nil, checkpoint.ErrInvalid
	}
	return &FamilyLog{family: f, number: number}, nil
}

// Close releases the two physical owners. The caller stops serving requests
// before closing. Borrowed log views do not own either file.
func (f *Family) Close() error {
	if f == nil {
		return nil
	}
	var err error
	if f.state != nil {
		err = f.state.Close()
	}
	if f.logs != nil {
		err = errors.Join(err, f.logs.Close())
	}
	return err
}

func (f *Family) openLog(number uint16) (*ledger.Journal, error) {
	scope, err := logstore.OpenAtomic(context.Background(), f.logs, f.layout, number,
		ledger.LocalJournalTables(), [][]byte{mirrorFamilyTable})
	if err != nil {
		return nil, err
	}
	return ledger.OpenBorrowedLocal(scope, f.origin(number), f.layout.Capacity)
}

func (f *Family) openReplica(number uint16, writable bool) (*Replica, error) {
	log, err := f.openLog(number)
	if err != nil {
		return nil, err
	}
	scope, err := logstore.OpenAtomic(context.Background(), f.state, f.layout, number,
		mirrorFamilyTables(), mirrorFamilySharedTables())
	if err != nil {
		return nil, err
	}
	r := &Replica{
		log:      log,
		state:    scope,
		origin:   f.origin(number),
		caName:   f.caName,
		caPublic: f.caPublic,
		maxBatch: f.maxBatch,
		readOnly: !writable,
		family:   f,
		number:   number,
	}
	err = r.read(func(tx database.ReadTransaction) error {
		origin, err := tx.Get(metaBucket, originKey)
		if err != nil || !bytes.Equal(origin, []byte(r.origin)) {
			return errors.Join(ErrReplica, err)
		}
		if err := checkMirrorMode(tx, f.fenced); err != nil {
			return err
		}
		key, err := tx.Get(metaBucket, familyPublicKey)
		if err != nil {
			return err
		}
		r.publicName, r.publicKey, err = decodeFamilyPublic(key)
		if err != nil {
			return err
		}
		id := sha256.Sum256([]byte(r.publicName))
		bound, err := tx.Get(signerBindingsTable, id[:])
		expected := sha256.Sum256(r.publicKey.Bytes())
		if err != nil || !bytes.Equal(bound, expected[:]) {
			return errors.Join(ErrReplica, err)
		}
		return checkActiveSigner(tx, r.publicName, r.publicKey)
	})
	if err != nil {
		return nil, err
	}
	state, err := r.State()
	if err != nil || state.Size > f.layout.Capacity {
		return nil, errors.Join(ErrReplica, err)
	}
	if writable {
		if r.publicName != f.signer.PublicName() || !bytes.Equal(r.publicKey.Bytes(), f.signer.Public().Bytes()) {
			return nil, ErrReplica
		}
		r.signer = f.signer
	}
	return r, nil
}
