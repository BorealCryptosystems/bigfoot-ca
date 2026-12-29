// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

// MaxMTCMirrorChangeNoteBytes bounds the offline checkpoint input. A checkpoint
// containing the two required ML-DSA-44 signatures fits within this bound,
// including the maximum origin and signer-name lengths.
const MaxMTCMirrorChangeNoteBytes = 16 << 10

// MTCMirrorChange observes the identity and head retained by a completed local
// metadata change. It is not a certificate, checkpoint or client trust update.
type MTCMirrorChange struct {
	Authority uuid.UUID              `json:"authority"`
	Journal   ledger.JournalIdentity `json:"journal"`
	Head      checkpoint.State       `json:"head"`
	MirrorID  []byte                 `json:"mirrorId"`
}

// ChangeMTCMirror admits an explicitly configured replacement mirror while
// retaining the CA ID, log number, journal UUID and all existing PKI records.
// Before preparing the mirror, the operator must check its key against all
// configured X.509 registries and their components. This local metadata change
// cannot inspect registries it does not own; NewGuardWithMTC refuses conflicting
// material at installation, even if this change was already committed.
// The operator must stop all CA and mirror writers and authenticate both
// configurations. The new mirror's checkpoint must carry valid CA and new
// mirror signatures over the exact fully published head. An empty journal
// requires an empty note; no signature of an empty MTC subtree is invented.
//
// This offline operation performs no network call, append, issuance or key
// rotation. Prepare the mirror separately, then deploy the next configuration
// and explicitly approved client policies. A lifecycle validator must already
// use a generic versioned policy; its stores and checkpoint are retained.
// An error does not prove absence of a commit. Inspect the durable role before
// taking another action; this function never replays or repairs an operation.
func ChangeMTCMirror(ctx context.Context, previous, next *config.Config, note []byte) (result MTCMirrorChange, err error) {
	if ctx == nil || previous == nil || next == nil || previous.DB == nil || next.DB == nil ||
		previous.MTC == nil || next.MTC == nil || previous.AuthorityConfig == nil || next.AuthorityConfig == nil ||
		!reflect.DeepEqual(previous.DB, next.DB) || len(note) > MaxMTCMirrorChangeNoteBytes {
		return result, errors.New("MTC mirror change requires two configurations for the same existing store")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if previous.Validate() != nil || next.Validate() != nil {
		return result, errors.New("MTC mirror change configuration is invalid")
	}
	if previous.MTC.MaxEntries != next.MTC.MaxEntries {
		return result, errors.New("MTC mirror change cannot change the journal capacity")
	}
	before, err := configuredAuthorityRole(previous, &options{})
	if err != nil || before.Role != string(mtcAuthorityRole) {
		return result, errors.New("MTC mirror change requires an MTC authority")
	}
	after, err := configuredAuthorityRole(next, &options{})
	if err != nil || after.Role != before.Role || bytes.Equal(before.MirrorID, after.MirrorID) {
		return result, errors.New("MTC mirror change requires a distinct mirror identifier")
	}
	before.Version, after.Version = 3, 3
	unchanged := after
	unchanged.MirrorID, unchanged.MirrorPublicHash = before.MirrorID, before.MirrorPublicHash
	if !reflect.DeepEqual(before, unchanged) {
		return result, errors.New("MTC mirror change cannot change the CA, log, authority or auxiliary stores")
	}
	store, err := openRoleStore(previous.DB, false)
	if err != nil {
		return result, errors.New("MTC mirror change store is unavailable")
	}
	defer func() { err = errors.Join(err, store.Shutdown()) }()
	raw, err := store.GetBoundedContext(ctx, authorityRoleTable, authorityRoleKey, 4096)
	if err != nil {
		return result, errors.Join(errors.New("MTC mirror change requires an existing durable role"), ctx.Err())
	}
	if isSQLAuthorityStore(previous.DB) {
		ids, err := decodeMTCSQLDomainIDs(raw, previous.MTC.Lifecycle != nil)
		if err != nil {
			return result, err
		}
		before.ViewDomainID, after.ViewDomainID = bytes.Clone(ids.View[:]), bytes.Clone(ids.View[:])
		if previous.MTC.Lifecycle != nil {
			before.LifecycleStateDomainID, after.LifecycleStateDomainID = bytes.Clone(ids.State[:]), bytes.Clone(ids.State[:])
			before.LifecycleAnchorDomainID, after.LifecycleAnchorDomainID = bytes.Clone(ids.Anchor[:]), bytes.Clone(ids.Anchor[:])
		}
	}
	expected, err := json.Marshal(before)
	if err != nil || !bytes.Equal(raw, expected) {
		return result, errors.New("MTC mirror change previous configuration differs from the durable role")
	}
	if previous.MTC.LastLogNumber != 0 {
		return changeMTCFamilyMirror(ctx, store, previous, next, before, after, raw, note)
	}
	tx := new(database.Tx)
	limit := certificate.DefaultLimits().MaxCertificateBytes
	identity, head, err := ledger.AddNoSQLJournalHeadCheck(ctx, tx, store, before.Origin,
		previous.MTC.MaxEntries, limit, limit)
	if err != nil {
		return result, errors.Join(errors.New("MTC mirror change requires a fully published, unchanged journal"), err)
	}
	if err := verifyMTCMirrorChangeNote(next.MTC, head, note); err != nil {
		return result, err
	}
	if err := ledger.AddNoSQLHistoricalMirror(ctx, tx, store, identity, head,
		previous.MTC.MirrorID, previous.MTC.MirrorPublic); err != nil {
		return result, err
	}
	if head.Size != 0 {
		if err := ledger.AddNoSQLPublishedNoteReplacement(ctx, tx, store, head, note); err != nil {
			return result, err
		}
	}
	if err := checkMTCMirrorLifecycle(ctx, previous, next, before); err != nil {
		return result, err
	}
	for _, binding := range []authorityRoleRecord{before, after} {
		if err := addMTCMirrorBinding(ctx, store, tx, binding.MirrorID, binding.MirrorPublicHash); err != nil {
			return result, err
		}
	}
	encoded, err := json.Marshal(after)
	if err != nil {
		return result, errors.New("MTC mirror change role encoding failed")
	}
	tx.Cmp(authorityRoleTable, authorityRoleKey, raw)
	tx.Set(authorityRoleTable, authorityRoleKey, encoded)
	if err := store.UpdateContext(ctx, tx); err != nil {
		return result, errors.Join(errors.New("MTC mirror change was not confirmed; inspect the durable role"), ctx.Err())
	}
	return MTCMirrorChange{
		Authority: uuid.MustParse(before.AuthorityID),
		Journal:   identity,
		Head:      head,
		MirrorID:  bytes.Clone(after.MirrorID),
	}, nil
}

func verifyMTCMirrorChangeNote(cfg *config.MTCConfig, head checkpoint.State, note []byte) error {
	if head.Size == 0 {
		if len(note) == 0 {
			return nil
		}
		return errors.New("an empty MTC journal requires an empty checkpoint input")
	}
	now := time.Now().Unix()
	for _, signer := range []struct {
		id     []byte
		public []byte
	}{
		{id: cfg.CAID, public: cfg.CAPublic},
		{id: cfg.MirrorID, public: cfg.MirrorPublic},
	} {
		name, err := certificate.Name(signer.id)
		if err != nil {
			return err
		}
		public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), signer.public)
		if err != nil {
			return errors.New("MTC mirror change public key is invalid")
		}
		observed, signature, err := cosign.ParseCheckpointNote(note, head.Origin, name, public)
		if err != nil || observed != head || signature.Timestamp == 0 || now <= 0 || signature.Timestamp > uint64(now) {
			return errors.New("MTC replacement mirror checkpoint does not authenticate the exact journal head")
		}
	}
	return nil
}

func addMTCMirrorBinding(ctx context.Context, store *db.DB, tx *database.Tx, id, publicHash []byte) error {
	hash := sha256.Sum256(id)
	key := append([]byte("mirror-id-v1/"), hash[:]...)
	value, err := store.GetBoundedContext(ctx, authorityRoleTable, key, sha256.Size)
	if database.IsErrNotFound(err) {
		value = nil
	} else if err != nil || !bytes.Equal(value, publicHash) {
		return errors.Join(errors.New("MTC mirror identifier is already bound to another key or cannot be checked"), ctx.Err())
	}
	tx.Cmp(authorityRoleTable, key, value)
	tx.Set(authorityRoleTable, key, publicHash)
	return nil
}
