// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

const historicalMirrorMaxBytes = 4096

// HistoricalMirror is public issuance metadata, not a current trust policy.
// Through is the exclusive end of the published prefix at key retirement.
// Readers may use it only to authenticate exact, already durable certificates
// or checkpoint effect receipts bounded by Through.
// It never authorizes signing or acceptance by a relying party.
type HistoricalMirror struct {
	ID      []byte `json:"id"`
	Public  []byte `json:"public"`
	Through uint64 `json:"through"`
}

type historicalMirrorRecord struct {
	Version int              `json:"version"`
	Journal JournalIdentity  `json:"journal"`
	Mirror  HistoricalMirror `json:"mirror"`
}

func historicalMirrorKey(id []byte) []byte {
	hash := sha256.Sum256(id)
	return append([]byte("historical-mirror-v1/"), hash[:]...)
}

func validHistoricalMirror(value HistoricalMirror) bool {
	if _, err := certificate.Name(value.ID); err != nil || value.Through == 0 || value.Through > merkle.MaxTreeSize {
		return false
	}
	_, err := mldsa.NewPublicKey(mldsa.MLDSA44(), value.Public)
	return err == nil
}

func decodeHistoricalMirror(raw []byte, identity JournalIdentity, id []byte) (HistoricalMirror, error) {
	var record historicalMirrorRecord
	if len(raw) == 0 || len(raw) > historicalMirrorMaxBytes || json.Unmarshal(raw, &record) != nil ||
		record.Version != 1 || record.Journal != identity || !bytes.Equal(record.Mirror.ID, id) || !validHistoricalMirror(record.Mirror) {
		return HistoricalMirror{}, ErrCorrupt
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, raw) {
		return HistoricalMirror{}, ErrCorrupt
	}
	return record.Mirror, nil
}

// AddNoSQLHistoricalMirror preserves an authenticated outgoing public key in
// the same transaction as the role/checkpoint change. The caller authenticates
// the identity and key, stops writers, and stages AddNoSQLJournalHeadCheck in
// this transaction. Empty journals have no historical issuance to preserve.
// Existing IDs cannot acquire another key or a smaller covered prefix.
// Discard tx on error; no mutation or signature occurs here.
func AddNoSQLHistoricalMirror(ctx context.Context, tx *database.Tx, store database.ContextBoundedReader,
	identity JournalIdentity, head checkpoint.State, id, public []byte,
) error {
	if ctx == nil || tx == nil || nilNoSQLDependency(store) || identity.Origin != head.Origin {
		return ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if head.Size == 0 {
		return nil
	}
	record := historicalMirrorRecord{Version: 1, Journal: identity,
		Mirror: HistoricalMirror{ID: bytes.Clone(id), Public: bytes.Clone(public), Through: head.Size}}
	if !validHistoricalMirror(record.Mirror) {
		return ErrCorrupt
	}
	key := historicalMirrorKey(id)
	old, err := store.GetBoundedContext(ctx, noSQLJournalTable, key, historicalMirrorMaxBytes)
	if database.IsErrNotFound(err) {
		old = nil
	} else if err != nil {
		return err
	} else {
		previous, err := decodeHistoricalMirror(old, identity, id)
		if err != nil || !bytes.Equal(previous.Public, public) || previous.Through > head.Size {
			return errors.Join(ErrConflict, err)
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > historicalMirrorMaxBytes {
		return errors.Join(ErrLimit, err)
	}
	tx.Cmp(noSQLJournalTable, key, old)
	tx.Set(noSQLJournalTable, key, encoded)
	return retireLDPNote(ctx, tx, store, identity, head)
}

// HistoricalMirror reads one retired public identity bound to this journal.
// The result is owned by the caller. Absence does not authorize a fallback.
// The caller must separately verify the exact stored DER, both signatures and
// a proof interval within Through; this record alone proves no certificate.
func (j *NoSQLJournal) HistoricalMirror(ctx context.Context, id []byte) (HistoricalMirror, bool, error) {
	if ctx == nil || j == nil {
		return HistoricalMirror{}, false, ErrCorrupt
	}
	if err := ctx.Err(); err != nil {
		return HistoricalMirror{}, false, err
	}
	if _, err := certificate.Name(id); err != nil {
		return HistoricalMirror{}, false, err
	}
	identity, err := j.Identity()
	if err != nil {
		return HistoricalMirror{}, false, err
	}
	raw, found, err := j.readValue(historicalMirrorKey(id), historicalMirrorMaxBytes)
	if err != nil || !found {
		return HistoricalMirror{}, false, err
	}
	record, err := decodeHistoricalMirror(raw, identity, id)
	if err != nil {
		return HistoricalMirror{}, false, err
	}
	published, err := j.Published()
	if err != nil || record.Through > published.Size {
		return HistoricalMirror{}, false, errors.Join(ErrCorrupt, err)
	}
	if err := ctx.Err(); err != nil {
		return HistoricalMirror{}, false, err
	}
	return record, true, nil
}
