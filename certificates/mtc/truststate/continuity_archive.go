// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"time"
)

// Relations are independently selected. An extension does not grant
// authority over siblings or prefixes of the rejected checkpoint.
const (
	CoverEqual uint8 = 1 << iota
	CoverPrefixes
	CoverExtensions
)

func (s HistoricalScope) valid(r GenerationHead, pairs []HeadConflict) bool {
	if s == (HistoricalScope{}) {
		return true
	}
	if s.Key == ([32]byte{}) || s.Cutoff <= 0 || s.Relations == 0 || s.Relations & ^uint8(CoverEqual|CoverPrefixes|CoverExtensions) != 0 {
		return false
	}
	for _, c := range pairs {
		a := c.endpoints(r.Log)
		if (a[0] == r && a[1] == s.Rejected) || (a[1] == r && a[0] == s.Rejected) {
			return true
		}
	}
	return false
}

func receiptInput(id [32]byte, observed int64) []byte {
	b := append([]byte("Bigfoot MTC archive receipt v1\x00"), id[:]...)
	return binary.BigEndian.AppendUint64(b, uint64(observed))
}

// IssueArchiveReceipt authenticates the submitted statements using the
// archive's local reader policy. The independent archive must control its
// clock and Ed25519 signer. The caller cannot prescribe an observation time.
// This operation neither approves a resolution nor admits a checkpoint.
func (store *GenerationStore) IssueArchiveReceipt(ctx context.Context, source string, e GenerationLogEvidence, signer crypto.Signer) (ArchiveReceipt, error) {
	if store == nil || signer == nil || store.access != generationAdmin {
		return ArchiveReceipt{}, ErrState
	}
	k, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(k) != ed25519.PublicKeySize {
		return ArchiveReceipt{}, ErrState
	}
	at := time.Now().UTC()
	_, _, d, err := store.currentDocument(ctx, at)
	if err != nil {
		return ArchiveReceipt{}, err
	}
	if d.Continuity == nil || !d.AllowsSource(source) || (source == "ldp-amendment-v3") != (e.LDP != nil) {
		return ArchiveReceipt{}, ErrState
	}
	v, err := qualify(ctx, d, e, at, d.freshness(source))
	if err != nil {
		return ArchiveReceipt{}, err
	}
	msg := receiptInput(v.id, at.Unix())
	sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil || !ed25519.Verify(k, msg, sig) {
		return ArchiveReceipt{}, ErrState
	}
	return ArchiveReceipt{Observed: at.Unix(), Signature: sig}, nil
}

func (s HistoricalScope) confirms(x opinion) bool {
	a := x.receipt
	return x.stale && x.window.policyStale && a != nil && x.id != ([32]byte{}) && a.Observed > 0 && a.Observed <= s.Cutoff && a.Observed <= x.received.Unix() &&
		ed25519.Verify(ed25519.PublicKey(s.Key[:]), receiptInput(x.id, a.Observed), a.Signature)
}

func linked(x, y GenerationHead, proofs []GenerationLogEvidence) bool {
	if x == y {
		return true
	}
	if x.Log != y.Log || x.Size == 0 || x.Size >= y.Size {
		return false
	}
	for _, e := range proofs {
		if e.Number != x.Log {
			continue
		}
		if e.Partition != nil && e.Partition.Verify(x.Size, x.Root, y.Size, y.Root) == nil || prefixLink(x, y, e.PreviousConsistency) {
			return true
		}
		for _, p := range e.Links {
			if p.Prefix == x && p.Target == y && prefixLink(x, y, p.Path) {
				return true
			}
		}
	}
	return false
}

func (s HistoricalScope) includes(x GenerationHead, proofs []GenerationLogEvidence) bool {
	switch {
	case x.Size == s.Rejected.Size:
		return s.Relations&CoverEqual != 0 && x == s.Rejected
	case x.Size < s.Rejected.Size:
		return s.Relations&CoverPrefixes != 0 && linked(x, s.Rejected, proofs)
	default:
		return s.Relations&CoverExtensions != 0 && linked(s.Rejected, x, proofs)
	}
}

func (h generationHead) covered(a, b opinion, proofs []GenerationLogEvidence) bool {
	for _, r := range h.Resolved {
		// The protected floor retains this decision on every verified advance.
		// A detached peer must independently prove its relation to R.
		for _, pair := range [][2]opinion{{a, b}, {b, a}} {
			x, y := pair[0], pair[1]
			if x.received.IsZero() {
				continue
			}
			for _, c := range r.Pairs {
				ends := c.opinions(h.Log)
				for i, u := range ends {
					v := ends[1-i]
					if u.id == ([32]byte{}) || v.id == ([32]byte{}) || u.GenerationHead != x.GenerationHead || u.id != x.id || v.GenerationHead != y.GenerationHead {
						continue
					}
					if v.id == y.id || y.received.IsZero() && y.GenerationHead == r.Resume {
						return true
					}
				}
			}
			if r.Scope == (HistoricalScope{}) || !r.Scope.confirms(x) || !r.Scope.includes(x.GenerationHead, proofs) {
				continue
			}
			if !(y.received.IsZero() && y.GenerationHead == h.opinion().GenerationHead) && !linked(r.Resume, y.GenerationHead, proofs) {
				continue
			}
			if _, conflict := compareOpinions(x, opinion{GenerationHead: r.Resume}, proofs); conflict {
				return true
			}
		}
	}
	return false
}
