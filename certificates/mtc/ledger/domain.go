// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/smallstep/nosql/database"
)

var domainKey = []byte("journal-domain-v1")

const domainRecordBytes = 1 + 16 + sha256.Size

// JournalIdentity names a logical storage domain, independently of protocol
// CA and mirror identifiers. Copying a store preserves its domain; it does
// not create a new authority. This observation is not an authorization or
// proof of exclusive ownership. A caller admitting participants must compare
// it with independently retained identities and reject duplicate domains.
type JournalIdentity struct {
	Domain uuid.UUID
	Origin string
}

func newJournalDomain(origin string) ([]byte, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, err
	}
	return journalDomainRecord(origin, id)
}

func journalDomainRecord(origin string, id uuid.UUID) ([]byte, error) {
	if id.Version() != 4 || id.Variant() != uuid.RFC4122 {
		return nil, ErrCorrupt
	}
	raw := make([]byte, domainRecordBytes)
	raw[0] = 1
	copy(raw[1:17], id[:])
	hash := sha256.Sum256([]byte(origin))
	copy(raw[17:], hash[:])
	return raw, nil
}

func parseJournalDomain(raw []byte, origin string) (uuid.UUID, error) {
	if len(raw) != domainRecordBytes || raw[0] != 1 {
		return uuid.Nil, ErrCorrupt
	}
	id, err := uuid.FromBytes(raw[1:17])
	hash := sha256.Sum256([]byte(origin))
	if err != nil || id.Version() != 4 || id.Variant() != uuid.RFC4122 || !bytes.Equal(raw[17:], hash[:]) {
		return uuid.Nil, ErrCorrupt
	}
	return id, nil
}

// Identity rechecks the persisted domain against the identity read at open.
// It never initializes or repairs a missing record. The caller retains the
// journal's existing ownership and closes it through Close.
func (j *Journal) Identity() (JournalIdentity, error) {
	var observed JournalIdentity
	if j == nil || j.domain == uuid.Nil {
		return observed, ErrCorrupt
	}
	err := j.read(func(tx database.ReadTransaction) error {
		state, err := readState(tx)
		if err != nil {
			return err
		}
		if state.Origin != j.origin {
			return ErrCorrupt
		}
		raw, err := journalBoundedRecord(tx, metaBucket, domainKey, domainRecordBytes)
		if err != nil {
			return err
		}
		id, err := parseJournalDomain(raw, j.origin)
		if err != nil || id != j.domain {
			return errors.Join(ErrCorrupt, err)
		}
		observed = JournalIdentity{
			Domain: id,
			Origin: j.origin,
		}
		return nil
	})
	return observed, err
}

// Identity reads the borrowed authority store without opening a second handle.
// Closing this wrapper does not close that store. Missing or changed identity
// is an error, never permission to install a replacement domain.
func (j *NoSQLJournal) Identity() (JournalIdentity, error) {
	var observed JournalIdentity
	if j == nil || j.domain == uuid.Nil {
		return observed, ErrCorrupt
	}
	if _, _, err := j.readState(); err != nil {
		return observed, err
	}
	raw, err := j.db.GetBounded(noSQLJournalTable, domainKey, domainRecordBytes)
	if err != nil {
		return observed, errors.Join(ErrCorrupt, err)
	}
	id, err := parseJournalDomain(raw, j.origin)
	if err != nil || id != j.domain {
		return observed, errors.Join(ErrCorrupt, err)
	}
	return JournalIdentity{
		Domain: id,
		Origin: j.origin,
	}, nil
}
