// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import "github.com/google/uuid"

// Outstanding tracks committed but unobserved effects, including software
// signatures that are not covered by an external provider fence. A mere
// reservation has no right to dispatch and therefore does not count.
type outstanding struct {
	Generation uuid.UUID
	Change     uint64
	Count      uint64
}

func (s *Store) outstanding(tx transaction, id uuid.UUID) (outstanding, error) {
	idx := s.config.index
	v, err := read[outstanding](tx, idx("effect-open", id[:]))
	if err == ErrMissing {
		if requireAbsent(tx, idx("effect-open-step", id[:], number(1))) != nil {
			return outstanding{}, ErrStore
		}
		return outstanding{Generation: id}, nil
	}
	if err != nil || v.Generation != id || !validCounter(v.Change) || v.Count > v.Change {
		return outstanding{}, ErrStore
	}
	mark, err := read[Digest](tx, idx("effect-open-step", id[:], number(v.Change)))
	if err != nil || mark != publicHash(v) || requireAbsent(tx, idx("effect-open-step", id[:], number(v.Change+1))) != nil {
		return outstanding{}, ErrStore
	}
	return v, nil
}

func (s *Store) checkOutstanding(tx transaction, id uuid.UUID) error {
	v, err := s.outstanding(tx, id)
	if err != nil {
		return err
	}
	if v.Count != 0 {
		return ErrBusy
	}
	return nil
}

func (s *Store) transitionOutstanding(tx transaction, e effectRecord) error {
	open := e.State == EffectUncertain
	if e.Version == 0 {
		if !open {
			return nil
		}
	} else {
		old, err := read[effectRecord](tx, s.config.index("effect", e.Plan.ID[:]))
		if err != nil || old.Version != e.Version || old.Commitment != e.Commitment {
			return ErrStore
		}
		if (old.State == EffectUncertain) == open {
			return nil
		}
		if open {
			return ErrConflict
		}
	}
	v, err := s.reservation(tx, e.Plan.ID)
	if err != nil {
		return err
	}
	id := v.Request.Path.Generation
	count, err := s.outstanding(tx, id)
	if err != nil {
		return err
	}
	if !validCounter(count.Change + 1) {
		return ErrConflict
	}
	count.Change++
	if open {
		count.Count++
	} else {
		if count.Count == 0 {
			return ErrStore
		}
		count.Count--
	}
	idx := s.config.index
	if err = insert(tx, idx("effect-open-step", id[:], number(count.Change)), publicHash(count)); err != nil {
		return err
	}
	return write(tx, idx("effect-open", id[:]), count)
}
