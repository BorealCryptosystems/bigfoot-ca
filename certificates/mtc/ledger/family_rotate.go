// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/smallstep/nosql/database"
)

// Rotate closes one full, published journal and selects its immediate
// successor. The independent view is prepared first; the authority commits
// the closure, next genesis and catalog together. No new certificate, signature
// or remote request is made. The caller has verified physical independence of
// views and the authority store. It supplies the currently authorized keys.
// from is mandatory: a stale caller cannot accidentally rotate another log.
// A commit error remains uncertain and is never retried here. Reads can inspect
// the durable outcome. The final landmark is allocated separately at cadence.
func (f *NoSQLFamily) Rotate(ctx context.Context, from uint16, views *cosign.NoSQLFamilyViews,
	caPublic *mldsa.PublicKey, mirrorID []byte, mirrorPublic *mldsa.PublicKey,
) (uint16, error) {
	if f == nil || ctx == nil || views == nil || caPublic == nil || mirrorPublic == nil {
		return 0, ErrCorrupt
	}
	f.rotation.Lock()
	defer f.rotation.Unlock()
	catalog, catalogRaw, err := f.read(ctx)
	if err != nil {
		return 0, err
	}
	if from != catalog.current {
		return 0, ErrClosedJournal
	}
	if from == f.config.Last {
		return 0, ErrLimit
	}
	journal, err := f.Journal(ctx, from, database.MaxBoundedGetValueBytes, database.MaxBoundedGetValueBytes)
	if err != nil {
		return 0, err
	}
	state, frontier, err := journal.readState()
	if err != nil || state.Size != f.config.Capacity {
		return 0, errors.Join(ErrConflict, err)
	}
	if _, pending, err := journal.Pending(); err != nil || pending {
		return 0, errors.Join(ErrConflict, err)
	}
	published, note, found, err := journal.PublishedCheckpoint()
	if err != nil || !found || published != state {
		return 0, errors.Join(ErrConflict, err)
	}
	closure := ClosedFamilyLog{
		Version: 1, FamilyHash: catalog.identity.Hash, Number: from, State: state,
		MirrorID: bytes.Clone(mirrorID), MirrorAlgorithm: "ML-DSA-44",
		MirrorPublic: mirrorPublic.Bytes(), MirrorFingerprint: sha256.Sum256(mirrorPublic.Bytes()),
		Note: note,
	}
	if err := f.verifyClosed(closure, from, caPublic); err != nil {
		return 0, err
	}
	closedRaw, err := json.Marshal(closure)
	if err != nil || len(closedRaw) > maxFamilyClosedBytes {
		return 0, errors.Join(ErrLimit, err)
	}
	firstOrigin, err := certificate.LogOrigin(f.config.CAID, 1)
	if err != nil {
		return 0, err
	}
	if err := views.CheckBinding(ctx, cosign.FamilyViewConfig{
		FirstOrigin: firstOrigin, FamilyHash: f.identity.Hash, CAPublicHash: f.config.CAPublicHash,
		Last: f.config.Last, Capacity: f.config.Capacity,
	}); err != nil {
		return 0, err
	}
	viewHead, err := views.Head(ctx, from, caPublic)
	if err != nil || viewHead != state {
		return 0, errors.Join(ErrCorrupt, err)
	}
	nextNumber := from + 1 // from < Last, so no uint16 wrap is possible.
	if err := views.PrepareGenesis(ctx, nextNumber); err != nil {
		return 0, err
	}
	if err := views.Empty(ctx, nextNumber); err != nil {
		return 0, err
	}
	landmark, err := journal.latestLandmark()
	if err != nil || landmark.AllocatedAt < 0 {
		return 0, errors.Join(ErrCorrupt, err)
	}
	oldScope, err := f.scope(ctx, from)
	if err != nil {
		return 0, err
	}
	nextScope, err := f.scope(ctx, nextNumber)
	if err != nil {
		return 0, err
	}
	previous := new(database.Tx)
	previous.Cmp(noSQLJournalTable, noSQLStateKey, encodeNoSQLState(state, frontier))
	previous.Cmp(noSQLJournalTable, noSQLPublishedKey, encodeNoSQLPublished(state))
	previous.Cmp(noSQLJournalTable, noSQLPendingKey, nil)
	receipt := append(encodeNoSQLPublished(state), note...)
	previous.Cmp(noSQLJournalTable, publishedCheckpointKey, receipt)
	domain, err := journalDomainRecord(journal.origin, f.identity.Domain)
	if err != nil {
		return 0, err
	}
	previous.Cmp(noSQLJournalTable, domainKey, domain)
	var landmarkNumber [8]byte
	binary.BigEndian.PutUint64(landmarkNumber[:], landmark.Number)
	landmarkRaw := encodeLandmark(landmark)
	previous.Cmp(noSQLJournalTable, noSQLLandmarkLatestKey, landmarkNumber[:])
	previous.Cmp(noSQLJournalTable, noSQLIndexKey('l', landmark.Number), landmarkRaw[:])
	next := new(database.Tx)
	origin, err := certificate.LogOrigin(f.config.CAID, nextNumber)
	if err != nil {
		return 0, err
	}
	if _, err := AddInitialNoSQLFamilyJournalState(next, origin, f.identity.Domain); err != nil {
		return 0, err
	}
	next.Cmp(noSQLFamilyTable, noSQLFamilyKey, catalogRaw)
	next.Cmp(noSQLFamilyLogs, familyLogKey(from), nil)
	next.Set(noSQLFamilyLogs, familyLogKey(from), closedRaw)
	next.Cmp(noSQLFamilyLandmarks, finalLandmarkKey(from), nil)
	if landmark.Size < state.Size {
		var finalSize [8]byte
		binary.BigEndian.PutUint64(finalSize[:], state.Size)
		next.Set(noSQLFamilyLandmarks, finalLandmarkKey(from), finalSize[:])
	}
	catalog.current = nextNumber
	catalog.lastLandmark = max(catalog.lastLandmark, uint64(landmark.AllocatedAt))
	next.Set(noSQLFamilyTable, noSQLFamilyKey, f.config.encode(catalog))
	err = logstore.UpdateTogether(ctx,
		logstore.ScopedUpdate{Scope: oldScope, Transaction: previous},
		logstore.ScopedUpdate{Scope: nextScope, Transaction: next})
	if err != nil {
		if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, database.ErrTransactionConflict) {
			return 0, err
		}
		return 0, errors.Join(ErrUncertain, err)
	}
	return nextNumber, nil
}
