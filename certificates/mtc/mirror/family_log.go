// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/smallstep/nosql/database"
)

// FamilyLog is a borrowed selector, not another physical store owner.
// Mutations always return through the family's single serialization point.
type FamilyLog struct {
	family *Family
	number uint16
}

func (l *FamilyLog) readReplica() (*Replica, error) {
	if l == nil || l.family == nil {
		return nil, ErrReplica
	}
	f := l.family
	current, err := f.current()
	if err != nil {
		return nil, err
	}
	if l.number <= current {
		return f.openReplica(l.number, false)
	}
	if err := f.state.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		return f.scope(f.state, tx, nil, l.number, mirrorFamilyTables(), func(scoped database.ReadTransaction, _ database.WriteTransaction) error {
			return emptyFamilyScope(scoped, mirrorFamilyTables())
		})
	}); err != nil {
		return nil, err
	}
	prepared := false
	err = f.logs.View(context.Background(), mirrorFamilyLimits(), func(tx database.ReadTransaction) error {
		return f.scope(f.logs, tx, nil, l.number, ledger.LocalJournalTables(), func(scoped database.ReadTransaction, _ database.WriteTransaction) error {
			_, err := scoped.Get(metaBucket, originKey)
			if database.IsErrNotFound(err) {
				return emptyFamilyScope(scoped, ledger.LocalJournalTables())
			}
			prepared = err == nil
			return err
		})
	})
	if err != nil {
		return nil, err
	}
	if prepared {
		if uint32(l.number) != uint32(current)+1 {
			return nil, ErrReplica
		}
		log, err := f.openLog(l.number)
		if err != nil {
			return nil, err
		}
		if err := log.CheckEmptyLocal(); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func (l *FamilyLog) State() (checkpoint.State, error) {
	r, err := l.readReplica()
	if err != nil {
		return checkpoint.State{}, err
	}
	if r == nil {
		return checkpoint.State{Origin: l.family.origin(l.number), Root: merkle.EmptyHash()}, nil
	}
	return r.State()
}

func (l *FamilyLog) LatestSignature() (checkpoint.State, cosign.Signature, bool, error) {
	r, err := l.readReplica()
	if err != nil {
		return checkpoint.State{}, cosign.Signature{}, false, err
	}
	if r == nil {
		return checkpoint.State{Origin: l.family.origin(l.number), Root: merkle.EmptyHash()}, cosign.Signature{}, false, nil
	}
	return r.LatestSignature()
}

func (l *FamilyLog) CheckpointNote() ([]byte, error) {
	r, err := l.readReplica()
	if err != nil || r == nil {
		return nil, errors.Join(ErrReplica, err)
	}
	return r.CheckpointNote()
}

func (l *FamilyLog) Apply(c checkpoint.Candidate, records []ledger.Record,
	proof []merkle.Hash, caSignature cosign.Signature,
) (cosign.Signature, error) {
	if err := l.validateApplyInput(c, records, caSignature); err != nil {
		return cosign.Signature{}, err
	}
	f := l.family
	if f.fenced {
		return cosign.Signature{}, ErrReplica
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	current, err := l.prepareApply(c, records, proof)
	if err != nil {
		return cosign.Signature{}, err
	}
	r, err := l.applyTarget(current)
	if err != nil {
		return cosign.Signature{}, err
	}
	return r.Apply(c, records, proof, caSignature)
}

func (l *FamilyLog) validateApplyInput(c checkpoint.Candidate, records []ledger.Record, caSignature cosign.Signature) error {
	if l == nil || l.family == nil {
		return ErrReplica
	}
	f := l.family
	if c.Origin != f.origin(l.number) || c.Validate() != nil || c.Size > f.layout.Capacity ||
		len(records) == 0 || len(records) > f.maxBatch || caSignature.Name != f.caName ||
		cosign.Verify(f.caPublic, caSignature, c.Origin, 0, c.Size, c.Root) != nil {
		return ErrReplica
	}
	return nil
}

// prepareApply checks a target while the family's existing mutation mutex is
// held. It neither advances the catalog nor creates the next log.
func (l *FamilyLog) prepareApply(c checkpoint.Candidate, records []ledger.Record, proof []merkle.Hash) (uint16, error) {
	f := l.family
	current, err := f.current()
	if err != nil {
		return 0, err
	}
	if l.number < current {
		// Closed logs retain their original receipt, but do not replay Apply
		// or invoke the old signer. Observation uses LatestSignature.
		return 0, ErrReplica
	}
	if l.number > current {
		if err := f.checkFullPredecessor(current); err != nil {
			return 0, err
		}
		if uint32(l.number) != uint32(current)+1 || c.PreviousSize != 0 ||
			c.PreviousRoot != merkle.EmptyHash() || uint64(len(records)) != c.Size || len(proof) != 0 {
			return 0, ErrReplica
		}
		entries := make([][]byte, len(records))
		ids := make(map[[32]byte]bool, len(records))
		for i, record := range records {
			if record.RequestID == [32]byte{} || ids[record.RequestID] {
				return 0, ErrReplica
			}
			if _, err := merkle.ParseLogEntry(record.Wire); err != nil {
				return 0, err
			}
			ids[record.RequestID] = true
			entries[i] = record.Wire
		}
		tree, err := merkle.NewTree(entries, f.layout.Capacity)
		if err != nil || tree.Root() != c.Root {
			return 0, errors.Join(ErrReplica, err)
		}
	}
	return current, nil
}

func (l *FamilyLog) applyTarget(current uint16) (*Replica, error) {
	if l.number > current {
		if err := l.family.advance(current, l.number); err != nil {
			return nil, err
		}
	}
	return l.family.writer(l.number)
}

// writer is called only with the family mutex held. It retains the current
// replica, including its bounded local reattestation cache, between requests.
func (f *Family) writer(number uint16) (*Replica, error) {
	if f.active == nil || f.activeLog != number {
		r, err := f.openReplica(number, true)
		if err != nil {
			return nil, err
		}
		f.active, f.activeLog = r, number
	}
	return f.active, nil
}

func (l *FamilyLog) SignSubtree(reference checkpoint.State, signature cosign.Signature,
	start, end uint64, hash merkle.Hash, proof []merkle.Hash,
) (cosign.Signature, error) {
	if l == nil || l.family == nil {
		return cosign.Signature{}, ErrReplica
	}
	f := l.family
	f.mu.Lock()
	defer f.mu.Unlock()
	current, err := f.current()
	if err != nil || l.number > current {
		return cosign.Signature{}, errors.Join(ErrReplica, err)
	}
	// A closed log may finish its landmark with the currently configured
	// signer only. openReplica rejects an old key after an explicit rotation.
	var r *Replica
	if l.number == current {
		r, err = f.writer(l.number)
	} else {
		r, err = f.openReplica(l.number, true)
	}
	if err != nil {
		return cosign.Signature{}, err
	}
	return r.SignSubtree(reference, signature, start, end, hash, proof)
}

func (l *FamilyLog) RefreshLocalCheckpoint(ctx context.Context, state checkpoint.State, ca cosign.Signature) (cosign.Signature, error) {
	if l == nil || l.family == nil || ctx == nil {
		return cosign.Signature{}, ErrReplica
	}
	if err := ctx.Err(); err != nil {
		return cosign.Signature{}, err
	}
	f := l.family
	f.mu.Lock()
	defer f.mu.Unlock()
	current, err := f.current()
	if err != nil || current != l.number {
		return cosign.Signature{}, errors.Join(ErrReplica, err)
	}
	r, err := f.writer(l.number)
	if err != nil {
		return cosign.Signature{}, err
	}
	return r.RefreshLocalCheckpoint(ctx, state, ca)
}
