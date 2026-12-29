// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

var mirrorFamilyTable = []byte("mtc_mirror_family")
var familyIdentityKey = []byte("identity")
var familyCurrentKey = []byte("current")
var familyPublicKey = []byte("cosigner-public-v1")

func mirrorFamilyTables() [][]byte { return [][]byte{metaBucket, checkpointsBucket} }

func mirrorFamilyLimits() database.TransactionLimits {
	return database.TransactionLimits{MaxKeyBytes: 35, MaxValueBytes: 65535}
}

func familyTablePresent(db database.AtomicStore) (bool, error) {
	var present bool
	err := db.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		var err error
		present, err = tx.TableExists(logstore.LayoutTable())
		return err
	})
	return present, err
}

func (f *Family) scope(owner database.AtomicStore, read database.ReadTransaction,
	write database.WriteTransaction, number uint16, tables [][]byte,
	action func(database.ReadTransaction, database.WriteTransaction) error,
) error {
	limits := mirrorFamilyLimits()
	limits.MaxKeyBytes -= 3
	shared := [][]byte{mirrorFamilyTable}
	if owner == f.state {
		shared = mirrorFamilySharedTables()
	}
	return logstore.InAtomicTransaction(owner, read, write, f.layout, number,
		tables, shared, limits, action)
}

func (f *Family) initialize(mode familyOpenMode) error {
	logPresent, err := familyTablePresent(f.logs)
	if err != nil {
		return err
	}
	statePresent, err := familyTablePresent(f.state)
	if err != nil || logPresent != statePresent {
		// A missing restoration partner is not a fresh family. No results
		// or rollback bounds are reconstructed from the remaining file.
		return errors.Join(ErrReplica, err)
	}
	if mode != familyOpenRuntime && !logPresent {
		return ErrReplica
	}
	if !logPresent {
		for _, item := range []struct {
			db     database.AtomicStore
			tables [][]byte
		}{
			{f.logs, ledger.LocalJournalTables()},
			{f.state, mirrorFamilyTables()},
		} {
			err := item.db.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
				for _, table := range append(item.tables, mirrorFamilyTable, signerBindingsTable) {
					present, err := tx.TableExists(table)
					if err != nil || present {
						return errors.Join(ErrReplica, err)
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		err = f.logs.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
			if err := logstore.InitializeAtomicLayout(tx, f.layout, ledger.LocalJournalTables(), [][]byte{mirrorFamilyTable}); err != nil {
				return err
			}
			if err := tx.Set(mirrorFamilyTable, familyIdentityKey, f.identity[:]); err != nil {
				return err
			}
			return f.scope(f.logs, tx, tx, 1, ledger.LocalJournalTables(), func(_ database.ReadTransaction, scoped database.WriteTransaction) error {
				return ledger.InitializeLocalTransaction(scoped, f.origin(1), f.layout.Capacity)
			})
		})
		if err != nil {
			return fmt.Errorf("initialize mirror log family: %w", err)
		}
	}
	first, err := f.openLog(1)
	if err != nil {
		return fmt.Errorf("open first mirror family log: %w", err)
	}
	identity, err := first.Identity()
	if err != nil {
		return err
	}
	f.domain = bytes.Clone(identity.Domain[:])
	if !statePresent {
		err = f.state.Modify(context.Background(), mirrorFamilyLimits(), func(tx database.WriteTransaction) error {
			if err := logstore.InitializeAtomicLayout(tx, f.layout, mirrorFamilyTables(), mirrorFamilySharedTables()); err != nil {
				return err
			}
			if f.fenced {
				if err := effect.InitTransaction(tx); err != nil {
					return err
				}
				if err := tx.Set(metaBucket, fencedModeKey, []byte{2}); err != nil {
					return err
				}
			}
			if err := tx.Set(mirrorFamilyTable, familyIdentityKey, f.stateIdentity()); err != nil {
				return err
			}
			if err := tx.Set(mirrorFamilyTable, familyPublishedThroughKey, []byte{0, 0}); err != nil {
				return err
			}
			return f.initializeState(tx, 1)
		})
		if err != nil {
			return fmt.Errorf("initialize mirror state family: %w", err)
		}
	}
	if err := f.logs.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		actual, err := tx.Get(mirrorFamilyTable, familyIdentityKey)
		if err != nil || !bytes.Equal(actual, f.identity[:]) {
			return errors.Join(ErrReplica, err)
		}
		return nil
	}); err != nil {
		return err
	}
	current, err := f.current()
	if err != nil {
		return err
	}
	f.active, err = f.openReplica(current, mode == familyOpenRuntime)
	if err != nil {
		return fmt.Errorf("open current mirror family replica: %w", err)
	}
	f.activeLog = current
	return nil
}

func (f *Family) stateIdentity() []byte {
	return append(bytes.Clone(f.identity[:]), f.domain...)
}

func (f *Family) current() (uint16, error) {
	var number uint16
	err := f.state.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		var err error
		number, err = f.readCurrent(tx)
		return err
	})
	return number, err
}

func emptyFamilyScope(tx database.ReadTransaction, tables [][]byte) error {
	for _, table := range tables {
		occupied := false
		if err := tx.Scan(table, database.ScanOptions{Limit: 1}, func([]byte, []byte) (bool, error) {
			occupied = true
			return false, nil
		}); err != nil {
			return err
		}
		if occupied {
			return ErrReplica
		}
	}
	return nil
}

func (f *Family) initializeState(tx database.WriteTransaction, number uint16) error {
	if err := checkSignerBinding(tx, f.signer.PublicName(), f.signer.Public()); err != nil {
		return err
	}
	id := sha256.Sum256([]byte(f.signer.PublicName()))
	key := sha256.Sum256(f.signer.Public().Bytes())
	if err := tx.Set(signerBindingsTable, id[:], key[:]); err != nil {
		return err
	}
	err := f.scope(f.state, tx, tx, number, mirrorFamilyTables(), func(_ database.ReadTransaction, scoped database.WriteTransaction) error {
		if err := emptyFamilyScope(scoped, mirrorFamilyTables()); err != nil {
			return err
		}
		if err := scoped.Set(metaBucket, originKey, []byte(f.origin(number))); err != nil {
			return err
		}
		if f.fenced {
			if err := scoped.Set(metaBucket, fencedModeKey, []byte{2}); err != nil {
				return err
			}
		}
		if err := scoped.Set(metaBucket, familyPublicKey, encodeFamilyPublic(f.signer.PublicName(), f.signer.Public())); err != nil {
			return err
		}
		return scoped.Set(metaBucket, currentKey, encodeState(checkpoint.State{
			Origin: f.origin(number),
			Root:   merkle.EmptyHash(),
		}))
	})
	if err != nil {
		return err
	}
	var current [2]byte
	binary.BigEndian.PutUint16(current[:], number)
	hash := sha256.Sum256([]byte(f.origin(number)))
	if _, err := tx.Get(mirrorFamilyTable, hash[:]); !database.IsErrNotFound(err) {
		return errors.Join(ErrReplica, err)
	}
	if err := tx.Set(mirrorFamilyTable, hash[:], current[:]); err != nil {
		return err
	}
	return tx.Set(mirrorFamilyTable, familyCurrentKey, current[:])
}

func encodeFamilyPublic(name string, key *mldsa.PublicKey) []byte {
	data := make([]byte, 2, 2+len(name)+mldsa.MLDSA44PublicKeySize)
	binary.BigEndian.PutUint16(data, uint16(len(name)))
	data = append(data, name...)
	return append(data, key.Bytes()...)
}

func decodeFamilyPublic(data []byte) (string, *mldsa.PublicKey, error) {
	if len(data) < 2+mldsa.MLDSA44PublicKeySize {
		return "", nil, ErrReplica
	}
	length := int(binary.BigEndian.Uint16(data))
	if length == 0 || len(data) != 2+length+mldsa.MLDSA44PublicKeySize {
		return "", nil, ErrReplica
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), data[2+length:])
	return string(data[2 : 2+length]), key, err
}

func (f *Family) readCurrent(tx database.ReadTransaction) (uint16, error) {
	identity, err := tx.Get(mirrorFamilyTable, familyIdentityKey)
	if err != nil || !bytes.Equal(identity, f.stateIdentity()) {
		return 0, errors.Join(ErrReplica, err)
	}
	current, err := tx.Get(mirrorFamilyTable, familyCurrentKey)
	if err != nil || len(current) != 2 {
		return 0, errors.Join(ErrReplica, err)
	}
	number := binary.BigEndian.Uint16(current)
	if number < f.layout.First || number > f.layout.Last {
		return 0, ErrReplica
	}
	hash := sha256.Sum256([]byte(f.origin(number)))
	indexed, err := tx.Get(mirrorFamilyTable, hash[:])
	if err != nil || !bytes.Equal(indexed, current) {
		return 0, errors.Join(ErrReplica, err)
	}
	return number, nil
}
