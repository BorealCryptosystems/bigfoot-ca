// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

func changeMTCFamilyMirror(ctx context.Context, store *db.DB, previous, next *config.Config,
	before, after authorityRoleRecord, rawRole, note []byte,
) (MTCMirrorChange, error) {
	family, err := openConfiguredMTCFamily(ctx, store, previous.MTC)
	if err != nil {
		return MTCMirrorChange{}, err
	}
	limit := certificate.DefaultLimits().MaxCertificateBytes
	if err := family.CheckClosedCompletions(ctx, time.Now(), limit, limit); err != nil {
		return MTCMirrorChange{}, err
	}
	_, number, err := family.Current(ctx)
	if err != nil {
		return MTCMirrorChange{}, err
	}
	journal, err := family.Journal(ctx, number, limit, limit)
	if err != nil {
		return MTCMirrorChange{}, err
	}
	head, oldNote, _, err := journal.PublishedCheckpoint()
	if err != nil {
		return MTCMirrorChange{}, err
	}
	if err := verifyMTCMirrorChangeNote(previous.MTC, head, oldNote); err != nil {
		return MTCMirrorChange{}, err
	}
	if err := verifyMTCMirrorChangeNote(next.MTC, head, note); err != nil {
		return MTCMirrorChange{}, err
	}
	public, token, err := journal.LocalPublicRecord(ctx)
	if err != nil {
		return MTCMirrorChange{}, err
	}
	if err := checkMTCMirrorPublicRecord(previous.MTC, journal, public); err != nil {
		return MTCMirrorChange{}, err
	}
	policyRole := before
	policyRole.LogNumber = number
	if err := checkMTCMirrorLifecycle(ctx, previous, next, policyRole); err != nil {
		return MTCMirrorChange{}, err
	}
	metadata := new(database.Tx)
	if isSQLAuthorityStore(previous.DB) {
		if err := addMTCSharedMirrorReplacement(store, metadata, rawRole, previous.MTC, next.MTC, head, oldNote, note); err != nil {
			return MTCMirrorChange{}, err
		}
	}
	for _, binding := range []authorityRoleRecord{before, after} {
		if err := addMTCMirrorBinding(ctx, store, metadata, binding.MirrorID, binding.MirrorPublicHash); err != nil {
			return MTCMirrorChange{}, err
		}
	}
	encoded, err := json.Marshal(after)
	if err != nil {
		return MTCMirrorChange{}, err
	}
	metadata.Cmp(authorityRoleTable, authorityRoleKey, rawRole)
	metadata.Set(authorityRoleTable, authorityRoleKey, encoded)
	identity, err := family.ReplaceCurrentMirror(ctx, store, ledger.CurrentMirrorReplacement{
		PreviousMirrorID:     previous.MTC.MirrorID,
		PreviousMirrorPublic: previous.MTC.MirrorPublic,
		Number:               number,
		Head:                 head,
		PreviousNote:         oldNote,
		PublicToken:          token,
		Note:                 note,
	}, [][]byte{authorityRoleTable}, metadata)
	if err != nil {
		return MTCMirrorChange{}, errors.Join(errors.New("MTC family mirror change was not confirmed; inspect the durable role"), err)
	}
	return MTCMirrorChange{
		Authority: uuid.MustParse(before.AuthorityID),
		Journal:   identity,
		Head:      head,
		MirrorID:  bytes.Clone(after.MirrorID),
	}, nil
}

// A refresh may have promoted a smaller, still authentic prefix. Verify it
// against the old key before discarding only its note in the metadata commit.
// Checked progress is preserved and must still match the immutable log.
func checkMTCMirrorPublicRecord(cfg *config.MTCConfig, journal *ledger.NoSQLJournal,
	record ledger.LocalPublicRecord,
) error {
	if len(record.Note) == 0 {
		return nil
	}
	identity, err := journal.Identity()
	if err != nil {
		return err
	}
	name, err := certificate.Name(cfg.CAID)
	if err != nil {
		return err
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), cfg.CAPublic)
	if err != nil {
		return err
	}
	head, _, err := cosign.ParseCheckpointNote(record.Note, identity.Origin, name, key)
	if err != nil || head.Size == 0 || head.Size > record.CheckedSize {
		return errors.Join(ledger.ErrCorrupt, err)
	}
	root, err := journal.RootAt(head.Size)
	if err != nil || root != head.Root {
		return errors.Join(ledger.ErrCorrupt, err)
	}
	return verifyMTCMirrorChangeNote(cfg, head, record.Note)
}
