// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package effect

import (
	"encoding/binary"

	"github.com/smallstep/nosql/database"
)

// Family receipts use the same three-byte log prefix as journal records.
// The metadata keys deliberately remain unprefixed: the owner's generation
// and outstanding-effect count apply to the complete independent service.
// Callers use the physical family transaction, not a per-log transaction.
// The enclosing service validates its immutable layout and log membership.
func familyKey(number uint16, id [32]byte) ([]byte, error) {
	if number == 0 || id == [32]byte{} {
		return nil, ErrInvalid
	}
	return receiptKey(number, id), nil
}

func receiptKey(number uint16, id [32]byte) []byte {
	if number == 0 {
		return id[:]
	}
	key := make([]byte, 35)
	key[0] = 1
	binary.BigEndian.PutUint16(key[1:3], number)
	copy(key[3:], id[:])
	return key
}

func snapshotKey(number uint16) []byte {
	if number == 0 {
		return publicSnapshotKey
	}
	key := make([]byte, 3, 3+len(publicSnapshotKey))
	key[0] = 1
	binary.BigEndian.PutUint16(key[1:3], number)
	return append(key, publicSnapshotKey...)
}

// ReadFamilyPublicSnapshotTransaction observes the exact snapshot and its
// completed receipt for one journal, in the physical family transaction.
func ReadFamilyPublicSnapshotTransaction(tx database.ReadTransaction, number uint16) (PublicSnapshot, bool, error) {
	if number == 0 {
		return PublicSnapshot{}, false, ErrInvalid
	}
	return readPublicSnapshotTransaction(tx, number)
}

// WriteFamilyPublicSnapshotTransaction atomically retains a journal's public
// snapshot and receipt while enforcing the common owner generation. It does
// not create or change the family's log catalog or private RPC mode.
func WriteFamilyPublicSnapshotTransaction(tx database.WriteTransaction, number uint16, snapshot PublicSnapshot) ([]byte, error) {
	if number == 0 {
		return nil, ErrInvalid
	}
	return writePublicSnapshotTransaction(tx, snapshot, number)
}

// BeginFamilyTransaction reserves one exact effect in a preinitialized family.
// number selects its receipts only; it does not partition owner generations.
// The caller owns the transaction and must allow keys of at least 35 bytes.
func BeginFamilyTransaction(tx database.WriteTransaction, number uint16, claim Claim) (Result, bool, error) {
	key, err := familyKey(number, claim.ID)
	if err != nil {
		return Result{}, false, err
	}
	return beginTransaction(tx, claim, key)
}

// LookupFamilyTransaction reads a receipt from exactly number without creating
// a journal or changing owner metadata. Absence grants no permission to replay.
func LookupFamilyTransaction(tx database.ReadTransaction, number uint16, id [32]byte) (Result, bool, error) {
	key, err := familyKey(number, id)
	if err != nil {
		return Result{}, false, err
	}
	return lookupTransaction(tx, id, key)
}

// CompleteFamilyTransaction retains the exact reply in its original journal.
// A reply from another journal cannot complete this receipt, and changed
// bytes cannot replace an already completed result.
func CompleteFamilyTransaction(tx database.WriteTransaction, number uint16, claim Claim, result []byte) error {
	key, err := familyKey(number, claim.ID)
	if err != nil {
		return err
	}
	return completeTransaction(tx, claim, result, key)
}

// InvalidateFamilyPublicSnapshot removes only a derived publication view in
// the same transaction as an authenticated offline signer replacement. The
// caller must stop writers, validate the family/current head and install the
// new identity in this transaction. Original effect receipts remain immutable;
// this neither grants an effect nor permits replay of an old promotion.
func InvalidateFamilyPublicSnapshot(tx database.WriteTransaction, number uint16) error {
	if tx == nil || number == 0 {
		return ErrInvalid
	}
	_, found, err := ReadFamilyPublicSnapshotTransaction(tx, number)
	if err != nil || !found {
		return err
	}
	return tx.Del(publicSnapshotBucket, snapshotKey(number))
}
