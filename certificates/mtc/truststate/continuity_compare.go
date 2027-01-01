// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

func statementDigest(p certificate.PolicyCosigner, size uint64, root merkle.Hash, timestamp uint64, signature []byte) [32]byte {
	b := []byte("MTC signed checkpoint\x00")
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.ID)))
	b = append(b, p.ID...)
	key := sha256.Sum256(p.Public.Bytes())
	b = append(b, key[:]...)
	b = binary.BigEndian.AppendUint64(b, size)
	b = append(b, root[:]...)
	b = binary.BigEndian.AppendUint64(b, timestamp)
	return sha256.Sum256(append(b, signature...))
}

// The signed input binds the instance-specific origin. Presentation order,
// channels, Merkle paths and optional invalid votes do not identify a vote.
func attestationDigest(instance [32]byte, e GenerationLogEvidence, stamps [][32]byte) [32]byte {
	slices.SortFunc(stamps, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	b := append([]byte("MTC qualified statements\x00"), instance[:]...)
	b = binary.BigEndian.AppendUint16(b, e.Number)
	b = binary.BigEndian.AppendUint64(b, e.Size)
	b = append(b, e.Root[:]...)
	for _, stamp := range stamps {
		b = append(b, stamp[:]...)
	}
	return sha256.Sum256(b)
}

type opinion struct {
	window generationCheckpointFreshness
	GenerationHead
	id       [32]byte
	received time.Time
	stale    bool
	receipt  *ArchiveReceipt
}

func (h generationHead) opinion() opinion {
	return opinion{GenerationHead: GenerationHead{Log: h.Log, Size: h.Size, Root: h.Root}, id: h.Attestation}
}
func (c HeadConflict) opinions(log uint16) [2]opinion {
	ends := c.endpoints(log)
	return [2]opinion{{GenerationHead: ends[0], id: c.FirstID}, {GenerationHead: ends[1], id: c.SecondID}}
}

func qualify(ctx context.Context, d TrustGenerationV1, e GenerationLogEvidence, at time.Time, f generationCheckpointFreshness) (opinion, error) {
	f.compareOnly = true
	if err := authenticateGenerationTarget(ctx, d, e, at, &f); err != nil {
		return opinion{}, err
	}
	return opinion{GenerationHead: GenerationHead{Log: e.Number, Size: e.Size, Root: e.Root}, received: at, window: f, stale: f.stale, id: f.id, receipt: e.Receipt}, nil
}

// A comparison consumes only a full prefix proof and an authenticated
// target. A bad target, a missing cut and an incomplete path prove nothing.
func compareOpinions(a, b opinion, proofs []GenerationLogEvidence) (HeadConflict, bool) {
	if a.Size == 0 || b.Size == 0 || a.Log != b.Log {
		return HeadConflict{}, false
	}
	if a.Size > b.Size {
		a, b = b, a
	}
	c := HeadConflict{Size: a.Size, First: a.Root, Second: b.Root, FirstID: a.id, SecondID: b.id}
	if a.Size == b.Size {
		return c, a.Root != b.Root
	}
	for _, e := range proofs {
		if e.Number != a.Log {
			continue
		}
		if p := e.Partition; p != nil {
			if root, path, err := p.PrefixProof(a.Size, b.Size, b.Root); err == nil && root != a.Root {
				c.SecondSize, c.Derived, c.Witness = b.Size, root, encodeWitness(path)
				return c, true
			}
		}
		check := func(path []merkle.Hash, seed merkle.Hash) bool {
			if len(path) == 0 || len(path) > maxGenerationProofHashes {
				return false
			}
			root, err := merkle.PrefixRoot(a.Size, b.Size, path, seed, b.Root)
			if err != nil || root == a.Root {
				return false
			}
			c.SecondSize, c.Derived, c.Witness = b.Size, root, encodeWitness(path)
			return true
		}
		if check(e.PreviousConsistency, a.Root) {
			return c, true
		}
		for _, l := range e.Links {
			if l.Target == b.GenerationHead && l.Prefix.Log == a.Log && l.Prefix.Size == a.Size && check(l.Path, l.Prefix.Root) {
				return c, true
			}
		}
		for _, vote := range e.Cosigners {
			if e.Size == a.Size && check(vote.Consistency, e.Root) {
				return c, true
			}
		}
	}
	return HeadConflict{}, false
}

const maxAcquisitionViews = 64

// One acquisition has no admission rights. Retain only verified opinions
// and bounded proof material, so later cuts can settle earlier comparisons.
type observations struct {
	views  []opinion
	proofs []GenerationLogEvidence
	bytes  int
}

func (s *observations) add(o opinion, e GenerationLogEvidence) error {
	if o.receipt != nil {
		receipt := *o.receipt
		if len(receipt.Signature) == 64 {
			receipt.Signature = slices.Clone(receipt.Signature)
			o.receipt = &receipt
		} else {
			o.receipt = nil
		}
	}
	found := false
	for i, v := range s.views {
		if v.id == o.id {
			if o.receipt != nil {
				s.views[i].receipt = o.receipt
			}
			found = true
			break
		}
	}
	if !found {
		if len(s.views) >= maxAcquisitionViews {
			return ErrLimit
		}
		s.views = append(s.views, o)
	}
	if e.Partition == nil && len(e.PreviousConsistency) == 0 && len(e.Links) == 0 && len(e.Cosigners) == 0 {
		return nil
	}
	if len(e.Links) > maxGenerationProofHashes || len(e.PreviousConsistency) > maxGenerationProofHashes || len(s.proofs) >= maxAcquisitionViews {
		return ErrLimit
	}
	p := GenerationLogEvidence{Number: e.Number, Size: e.Size, Root: e.Root, PreviousConsistency: slices.Clone(e.PreviousConsistency)}
	size := len(p.PreviousConsistency) * 32
	if e.Partition != nil {
		v := *e.Partition
		if len(v.Cuts) > merkle.MaxPartitionCuts || len(v.Hashes) > merkle.MaxPartitionHashes {
			return ErrLimit
		}
		v.Cuts = slices.Clone(v.Cuts)
		v.Hashes = slices.Clone(v.Hashes)
		p.Partition = &v
		size += len(v.Cuts)*8 + len(v.Hashes)*32
	}
	for _, l := range e.Links {
		if len(l.Path) > maxGenerationProofHashes {
			return ErrLimit
		}
		l.Path = slices.Clone(l.Path)
		p.Links = append(p.Links, l)
		size += len(l.Path)*32 + 84
	}
	for _, v := range e.Cosigners {
		if len(v.Consistency) > maxGenerationProofHashes {
			return ErrLimit
		}
		if len(v.Consistency) > 0 {
			size += 32 * len(v.Consistency)
			p.Cosigners = append(p.Cosigners, GenerationCheckpointEvidence{Consistency: slices.Clone(v.Consistency)})
		}
	}
	if size != 0 {
		if size > 4<<20-s.bytes {
			return ErrLimit
		}
		s.bytes += size
		s.proofs = append(s.proofs, p)
	}
	return nil
}

// ErrResolvedReplay denies a previously resolved observation without reopening the incident.
var ErrResolvedReplay = errors.New("CHECKPOINT_RESOLVED_REPLAY")

// compare checks every available pair before any application decision.
// A replay exception denies use and never clears an open alarm.
func (s *observations) compare(h generationHead, captured generationHead, handle func(HeadConflict) error) error {
	var result error
	refs := []opinion{h.opinion()}
	if captured.Size != 0 && captured.Size != h.Size {
		refs = append(refs, captured.opinion())
	}
	for _, pair := range h.pairs() {
		ends := pair.opinions(h.Log)
		refs = append(refs, ends[:]...)
	}
	for _, r := range h.Resolved {
		if r.Resume.Size != h.Size {
			refs = append(refs, opinion{GenerationHead: r.Resume})
		}
	}
	seen := make(map[HeadConflict]bool)
	compare := func(a, b opinion) {
		c, conflict := compareOpinions(a, b, s.proofs)
		if !conflict || seen[c] {
			return
		}
		seen[c] = true
		if h.covered(a, b, s.proofs) {
			if result == nil {
				result = ErrResolvedReplay
			}
			return
		}
		if err := handle(c); err != nil {
			result = errors.Join(result, err)
		}
	}
	for i, v := range s.views {
		for _, r := range refs {
			compare(r, v)
		}
		for _, prior := range s.views[:i] {
			compare(prior, v)
		}
	}
	return result
}

func (v *GenerationVerifier) compareOne(ctx context.Context, before capturedGenerationPair, current generationCurrent, d TrustGenerationV1, e GenerationLogEvidence, at time.Time, f generationCheckpointFreshness, preview bool, attempt int) error {
	var batch observations
	auxErr := batch.auxiliary(ctx, d, e, at, f)
	o, addErr := qualify(ctx, d, e, at, f)
	if addErr == nil {
		addErr = batch.add(o, e)
	}
	h := current.security.logState(v.log)
	err := batch.compare(h, v.security.logState(v.log), func(c HeadConflict) error {
		if preview {
			return ErrDivergence
		}
		return v.reportConflict(ctx, before, current, d, c, o.window, attempt)
	})
	if err != nil {
		return err
	}
	return errors.Join(auxErr, addErr)
}

// Check all solicited opinions under the installed policy before a failed
// candidate or an unrelated log can end preparation.
func (p *PreparedGeneration) compareUpdate(ctx context.Context, previous generationSecurity, d TrustGenerationV1, logs []GenerationLogEvidence, now time.Time, mode generationValidation) error {
	source := "files"
	if mode == generationValidationDelegated {
		source = "trusted-update"
	}
	installed, err := p.installedTargetPolicy(source, now)
	if err != nil {
		return nil
	}
	wanted := make(map[uint16]bool)
	for _, l := range d.Logs {
		if len(l.Retained) > 0 {
			wanted[l.Number] = true
		}
	}
	if d.Resolution != nil {
		wanted[d.Resolution.Resume.Log] = true
	}
	byLog := make(map[uint16]*observations)
	var result error
	at := time.Now().UTC()
	for i, e := range logs {
		if !wanted[e.Number] || e.LDP != nil {
			continue
		}
		if byLog[e.Number] == nil {
			byLog[e.Number] = new(observations)
		}
		if err := byLog[e.Number].auxiliary(ctx, installed, e, at, installed.freshness(source)); err != nil {
			result = err
			continue
		}
		o, err := qualify(ctx, installed, e, at, installed.freshness(source))
		if err != nil {
			continue
		}
		h := previous.logState(e.Number)
		if i == 0 && d.Resolution != nil && o.GenerationHead == d.Resolution.Resume && h.containsPosition(o.GenerationHead) && !o.stale {
			// The selected R is explicitly reauthenticated for recovery.
			continue
		}

		if err := byLog[e.Number].add(o, e); err != nil {
			result = err
		}
	}
	for log, batch := range byLog {
		h := previous.logState(log)
		v := GenerationVerifier{store: p.owner, security: previous, log: log}
		err := batch.compare(h, h, func(c HeadConflict) error { return v.preserveConflict(ctx, c, nil) })
		result = errors.Join(result, err)
	}
	return result
}
