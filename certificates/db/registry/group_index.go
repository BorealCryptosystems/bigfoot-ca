// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
)

// MemberCursor pins group definitions and issuance counts. An intervening
// change requires a new first page instead of mixing two snapshots.
type MemberCursor struct {
	Snapshot Digest `json:"snapshot"`
	After    Digest `json:"after"`
}

type MemberPage struct {
	Entries []CertificateMembership `json:"entries"`
	Next    MemberCursor            `json:"next,omitzero"`
}

func (s *Store) memberSnapshot(ctx context.Context, tx transaction, head PopulationRevision) (Digest, uint64, error) {
	sum := sha256.New()
	sum.Write(head.Digest[:])
	authority := s.AuthorityID()
	sum.Write(authority[:])
	var total uint64
	err := tx.walkPrefix(s.config.index("obligations"), func(k, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		parts, err := decode(k, 4)
		if err != nil || len(parts[3]) != 16 {
			return ErrStore
		}
		o, err := s.obligations(tx, uuid.UUID(parts[3]))
		if err != nil || o.Fulfilled > ^uint64(0)-total {
			return ErrStore
		}
		sum.Write(parts[3])
		sum.Write(number(o.Fulfilled))
		total += o.Fulfilled
		return nil
	})
	if err != nil {
		return Digest{}, 0, err
	}
	return Digest(sum.Sum(nil)), total, nil
}

// walkMembers reuses the exact DER index written by saveReceipt. A caller
// obtains no membership by reserving a serial or merely starting an order.
func (s *Store) walkMembers(ctx context.Context, tx transaction, head PopulationRevision, after Digest, visit func(CertificateMembership) error) error {
	return tx.walkPrefix(s.config.index("issued-der"), func(k, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		parts, err := decode(k, 4)
		if err != nil || len(parts[3]) != 32 {
			return ErrStore
		}
		fp := Digest(parts[3])
		if bytes.Compare(fp[:], after[:]) <= 0 {
			return nil
		}
		var id uuid.UUID
		if canonical(raw, &id) != nil || !validID(id) {
			return ErrStore
		}
		m, err := s.memberAt(tx, id, head.Digest)
		if err != nil || m.Fingerprint != fp {
			return ErrStore
		}
		return visit(m)
	})
}

// GroupMembers reads at most limit matching leaves in fingerprint order.
// Only an authorized administrative caller may expose the returned data.
func (s *Store) GroupMembers(ctx context.Context, group uuid.UUID, cursor MemberCursor, limit int) (MemberPage, error) {
	var page MemberPage
	if ctx == nil || !validID(group) || limit < 1 || limit > 256 || present(cursor.After) != present(cursor.Snapshot) {
		return page, ErrInvalid
	}
	full := errors.New("end of requested page")
	err := s.run(false, func(tx transaction) error {
		head, c, err := s.administrativeGroups(tx)
		if err != nil {
			return err
		}
		if _, err = c.group(group); err != nil {
			return err
		}
		snapshot, _, err := s.memberSnapshot(ctx, tx, head)
		if err != nil {
			return err
		}
		if present(cursor.Snapshot) && snapshot != cursor.Snapshot {
			return ErrConflict
		}
		err = s.walkMembers(ctx, tx, head, cursor.After, func(m CertificateMembership) error {
			if m.Historical || m.Current != group {
				return nil
			}
			if len(page.Entries) == limit {
				page.Next = MemberCursor{Snapshot: snapshot, After: page.Entries[limit-1].Fingerprint}
				return full
			}
			page.Entries = append(page.Entries, m)
			return nil
		})
		if err == full {
			return nil
		}
		return err
	})
	if err != nil {
		return MemberPage{}, err
	}
	return page, nil
}
