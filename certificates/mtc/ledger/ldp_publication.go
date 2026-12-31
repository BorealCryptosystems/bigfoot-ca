// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/internal/logstore"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

var errLDPReceipt = errors.New("invalid LDP publication receipt; verify the journal backup")

type selectionAuthority interface {
	PublicationChecks(checkpoint.State) (*database.Tx, error)
	CompletedEffect([32]byte) (effect.Claim, []byte, error)
}

// LatestLDPBoundary is a constant-cost trigger for early selection. Neither
// this hint nor a GET ever reallocates landmarks.
func (j *LDPStore) LatestLDPBoundary() (uint64, error) {
	latest, err := j.latestLandmark()
	return latest.Number, err
}

// SelectLDP prepares both common windows before one conditional transition.
// The caller supplies the fully authenticated, freshly attested candidate
// and the exact bytes it observed, never a checkpoint suggested by a reader.
func (j *LDPStore) SelectLDP(ctx context.Context, effects effect.Claimer, prior []byte, state checkpoint.State, note []byte, now time.Time, maxActive int) error {
	if ctx == nil {
		return ErrConflict
	}
	if err := j.checkLDPScope(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if maxActive <= 0 || maxActive > 256 || state.Origin != j.origin || state.Size == 0 ||
		state.Validate() != nil || j.fenced == nilNoSQLDependency(effects) {
		return ErrConflict
	}
	published, err := j.Published()
	if err != nil || published != state {
		return errors.Join(ErrConflict, err)
	}
	var prev LDPSelection
	if prior != nil {
		prev, err = j.decodeSelection(prior)
		if err != nil || prev.SelectedAt.After(now) || prev.State.Size > state.Size ||
			prev.State.Size == state.Size && prev.State.Root != state.Root {
			return errors.Join(ErrConflict, err)
		}
	}
	latest, active, err := j.ActiveLandmarks(now, maxActive)
	if err != nil || len(active) == 0 || active[0].Size > state.Size {
		return errors.Join(ErrConflict, err)
	}
	// No addressable interval yet. Do not advertise a fictitious LDP size.
	if len(active) < 2 {
		return nil
	}
	list, err := MarshalActiveLandmarks(latest, active, now)
	if err != nil {
		return err
	}
	s := LDPSelection{State: state, Note: note, SelectedAt: now, Landmarks: list, Positions: slices.Clone(prev.Positions)}
	if prev.State.Size < state.Size {
		s.Positions = append(s.Positions, state.Size)
		s.Positions = s.Positions[max(0, len(s.Positions)-13):]
	}
	for i, p := range []*merkle.Partition{&s.Recent, &s.Extended} {
		cuts, err := merkle.WindowCuts(s.Positions, 4+8*i)
		if err != nil {
			return err
		}
		if i == 1 && slices.Equal(cuts, s.Recent.Cuts) {
			*p = s.Recent
			continue
		}
		*p, err = j.LDPPartition(ctx, cuts, state)
		if err != nil {
			return err
		}
	}
	wire, err := j.encodeSelection(s)
	if err != nil {
		return err
	}
	domain, err := journalDomainRecord(j.origin, j.domain)
	if err != nil {
		return err
	}
	tx := new(database.Tx)
	tx.Cmp(j.table, domainKey, domain)
	tx.Cmp(j.table, noSQLPublishedKey, encodeNoSQLPublished(state))
	if err := j.compareBoundary(tx, active[0]); err != nil {
		return err
	}
	visible, _, err := j.readValue(ldpSelectionKey, maxLDPValueBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(visible, prior) {
		if _, decErr := j.decodeSelection(visible); decErr == nil {
			return ErrConflict
		}
	}
	tx.Cmp(j.table, ldpSelectionKey, visible)
	tx.Cmp(j.table, ldpReceiptKey, prior)
	if err := j.indexLDPSize(tx, prev.State.Size, state.Size); err != nil {
		return err
	}
	// One previous same-size envelope keeps an in-flight multi-GET
	// acquisition usable across refresh. A size change has a new bitmap.
	if prev.State == state && !prev.Retired && !bytes.Equal(prior, wire) {
		tx.Set(j.table, ldpPreviousKey, prior)
	} else if prev.State != state || prev.Retired {
		tx.Del(j.table, ldpPreviousKey)
	}
	tx.Set(j.table, ldpReceiptKey, wire)
	tx.Set(j.table, ldpSelectionKey, wire)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := j.commitLDPSelection(ctx, effects, state, tx); err != nil {
		// Reading back exact committed bytes can confirm this one transition.
		// A different envelope is never replayed or counted as this writer's.
		_, actual, readErr := j.LDPSelection(ctx)
		if errors.Is(err, database.ErrCompareFailed) || errors.Is(err, ErrConflict) {
			return errors.Join(ErrConflict, err, readErr)
		}
		if readErr == nil && bytes.Equal(actual, wire) {
			return nil
		}
		return errors.Join(ErrUncertain, err, readErr)
	}
	return nil
}

func (j *LDPStore) commitLDPSelection(ctx context.Context, effects effect.Claimer, state checkpoint.State, tx *database.Tx) error {
	writer, ok := j.db.(database.ContextUpdater)
	if !ok {
		return database.ErrOpNotSupported
	}
	if !j.fenced {
		return writer.UpdateContext(ctx, tx)
	}
	if err := j.authority.AuthorizePublicCheckpoint(effects, state); err != nil {
		return err
	}
	authority, ok := effects.(selectionAuthority)
	if !ok {
		return ErrConflict
	}
	base, wire, result, found, err := j.authority.readNoSQLPublicSnapshot()
	if err != nil || !found || base.Proof.Candidate.State != state || base.Claim.Kind != effect.PublicCAPromotionKind {
		return errors.Join(ErrConflict, err)
	}
	claim, receipt, err := authority.CompletedEffect(base.Claim.ID)
	if err != nil || claim != base.Claim || !bytes.Equal(receipt, result) {
		return errors.Join(ErrConflict, err)
	}
	checks, err := authority.PublicationChecks(state)
	if err != nil {
		return errors.Join(ErrConflict, err)
	}
	tx.Cmp(j.table, noSQLPublicSnapshotKey, wire)
	tx.Cmp(j.table, noSQLPublicReceiptKey, result)
	if j.authority != nil && j.authority.family != nil {
		scope, ok := j.db.(*logstore.DB)
		if !ok {
			return ErrConflict
		}
		return scope.UpdateWithChecks(ctx, checks, tx)
	}
	checks.Operations = append(checks.Operations, tx.Operations...)
	return writer.UpdateContext(ctx, checks)
}

const (
	LDPIndexMissing uint8 = iota
	LDPIndexComplete
	LDPIndexPartial
)

func (j *LDPStore) readLDPIndex(block uint64) ([64]byte, uint8, []byte, error) {
	var mask [64]byte
	key := noSQLIndexKey('I', block)
	const header = 2 + 64
	wire, found, err := j.readValue(key, header+sha256.Size)
	if err != nil || !found {
		return mask, LDPIndexMissing, nil, err
	}
	if len(wire) != header+sha256.Size || wire[0] != 3 ||
		wire[1] != LDPIndexComplete && wire[1] != LDPIndexPartial ||
		!bytes.Equal(wire[header:], j.ldpDigest(key, wire[:header])) {
		return mask, 0, nil, ErrCorrupt
	}
	copy(mask[:], wire[2:header])
	if block == 0 && mask[0]&1 != 0 || mask == [64]byte{} {
		return [64]byte{}, 0, nil, ErrCorrupt
	}
	return mask, wire[1], wire, nil
}

func (j *LDPStore) indexLDPSize(tx *database.Tx, previous, n uint64) error {
	key := noSQLIndexKey('I', n/512)
	mask, status, wire, err := j.readLDPIndex(n / 512)
	if err != nil {
		return err
	}
	if status == LDPIndexMissing {
		status = LDPIndexComplete
		if previous != 0 && previous/512 == n/512 {
			status = LDPIndexPartial
		}
	} else {
		if previous == 0 {
			return errors.Join(ErrCorrupt, errLDPReceipt)
		}
		if previous/512 != n/512 || mask[(previous%512)/8]&(1<<(previous%8)) == 0 {
			return ErrCorrupt
		}
		for i := previous%512 + 1; i < 512; i++ {
			if mask[i/8]&(1<<(i%8)) != 0 {
				return ErrCorrupt
			}
		}
	}
	tx.Cmp(j.table, key, wire)
	mask[(n%512)/8] |= 1 << (n % 8)
	next := append([]byte{3, status}, mask[:]...)
	tx.Set(j.table, key, append(next, j.ldpDigest(key, next)...))
	return nil
}

// LDPIndex is a distribution hint, never a trust anchor. Missing pages are
// explicitly unavailable. Malformed pages and mixed snapshots fail closed.
func (j *LDPStore) LDPIndex(block, n uint64, token []byte) ([64]byte, uint8, error) {
	var zero [64]byte
	if block > merkle.MaxTreeSize/512 || n == 0 || n > merkle.MaxTreeSize || block*512 >= n || len(token) == 0 {
		return zero, 0, ErrConflict
	}
	mask, status, _, err := j.readLDPIndex(block)
	if err != nil {
		return zero, 0, err
	}
	if status != LDPIndexMissing && n/512 == block {
		if mask[(n%512)/8]&(1<<(n%8)) == 0 {
			return zero, 0, ErrCorrupt
		}
		mask[(n%512)/8] &^= 1 << (n % 8)
	}
	if _, err := merkle.ActiveCompact(n, 0, block, mask); err != nil {
		return zero, 0, err
	}
	if err := j.CheckLDPSelection(token); err != nil {
		return zero, 0, err
	}
	return mask, status, nil
}

// CheckLDPSelection prevents serving a mixed index after a concurrent CAS.
func (j *LDPStore) CheckLDPSelection(token []byte) error {
	current, found, err := j.readValue(ldpSelectionKey, maxLDPValueBytes)
	if err != nil || !found || !bytes.Equal(current, token) {
		return errors.Join(ErrConflict, err)
	}
	return nil
}

// Retire the old cosignature in the same transaction as an offline mirror
// change. The selected sizes, windows and bitmap survive that change. Only
// a new authenticated promotion can make the envelope public again.
func retireLDPNote(ctx context.Context, tx *database.Tx, reader database.ContextBoundedReader, identity JournalIdentity, head checkpoint.State) error {
	read := func(key []byte) ([]byte, error) {
		v, err := reader.GetBoundedContext(ctx, noSQLJournalTable, key, maxLDPValueBytes)
		if database.IsErrNotFound(err) {
			return nil, nil
		}
		return v, err
	}
	raw, err := read(ldpReceiptKey)
	if err != nil {
		return err
	}
	visible, err := read(ldpSelectionKey)
	if err != nil {
		return err
	}
	tx.Cmp(noSQLJournalTable, ldpSelectionKey, visible)
	tx.Cmp(noSQLJournalTable, ldpReceiptKey, raw)
	if raw == nil {
		if visible != nil {
			return errors.Join(ErrCorrupt, errLDPReceipt)
		}
		return ctx.Err()
	}
	store := LDPStore{origin: identity.Origin, domain: identity.Domain}
	previous, err := store.decodeSelection(raw)
	if err != nil || previous.State.Size > head.Size || previous.State.Size == head.Size && previous.State != head {
		return errors.Join(ErrConflict, errLDPReceipt, err)
	}
	if !bytes.Equal(visible, raw) {
		if _, err := store.decodeSelection(visible); err == nil {
			return errors.Join(ErrConflict, errLDPReceipt)
		}
	}
	tx.Del(noSQLJournalTable, ldpPreviousKey)
	if !previous.Retired || !bytes.Equal(visible, raw) {
		previous.Note, previous.Retired = nil, true
		wire, err := store.encodeSelection(previous)
		if err != nil {
			return err
		}
		tx.Set(noSQLJournalTable, ldpSelectionKey, wire)
		tx.Set(noSQLJournalTable, ldpReceiptKey, wire)
	}
	return ctx.Err()
}

// PreviousLDP returns only the previous envelope at the *same* immutable
// position. The caller must check freshness, signatures, identity and the
// current CAS token a second time after constructing the common object.
func (j *LDPStore) PreviousLDP(current LDPSelection, token []byte) (LDPSelection, error) {
	raw, ok, err := j.readValue(ldpPreviousKey, maxLDPValueBytes)
	if err != nil || !ok || current.Retired {
		return LDPSelection{}, errors.Join(ErrConflict, err)
	}
	prior, err := j.decodeSelection(raw)
	if err != nil || prior.Retired || prior.SelectedAt.After(current.SelectedAt) || prior.State != current.State || !slices.Equal(prior.Positions, current.Positions) {
		return LDPSelection{}, errors.Join(ErrConflict, err)
	}
	return prior, j.CheckLDPSelection(token)
}

// LatestFinalLDP bounds the selection priority by the first outstanding final
// allocation. The family already orders that queue by increasing log number.
func (f *NoSQLFamily) LatestFinalLDP(ctx context.Context, through uint16) (uint16, error) {
	if f == nil || ctx == nil || through >= f.config.Last {
		return 0, ErrConflict
	}
	pending, _, err := f.pendingFinalLandmark(ctx)
	if err != nil {
		return 0, err
	}
	if pending != 0 {
		through = min(through, pending-1)
	}
	return through, nil
}
