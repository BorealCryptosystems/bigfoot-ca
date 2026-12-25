// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/ed25519"
	"crypto/sha256"
	"time"

	"github.com/google/uuid"
)

// RecoveryProof is an offline operator's evidence, not a requested state.
// Exclusion is the protected reference to verified producer extinction.
// Actor and Proof are authenticated mandate and evidence references, not
// credentials. Isolation requires separate power to revoke the exact serial.
type RecoveryProof struct {
	Authority   uuid.UUID
	Epoch       uint64
	Expected    Revision
	ID          uuid.UUID
	Commitment  Digest
	Version     uint64
	Actor       Digest
	Proof       Digest
	Exclusion   Digest
	Leaf        []byte
	ProviderKey ed25519.PublicKey
	Attestation []byte
	Isolation   *RevocationRequest
}

// ProviderStatement is the domain-separated message of a provider's final
// observation. A zero fingerprint specifically asserts definitive refusal
// and exclusion of late completion. The provider verification key is pinned
// by SHA-256 in Binding.Provider before commitment. This adapter does not
// fetch observations or contact providers on recovery.
func ProviderStatement(commitment, fingerprint Digest) []byte {
	label := "bigfoot/effect/observed-result/v1"
	if !present(fingerprint) {
		label = "bigfoot/effect/final-refusal-no-late-effect/v1"
	}
	return encode([]byte(label), commitment[:], fingerprint[:])
}

type recoveryFact struct {
	leaf      []byte
	refused   bool
	isolation *RevocationRequest
}

func (g *Guard) resolve(e effectRecord, p RecoveryProof) (recoveryFact, error) {
	var none recoveryFact
	if !e.Dispatched {
		if len(p.Leaf) != 0 || len(p.Attestation) != 0 || len(p.ProviderKey) != 0 || p.Isolation != nil {
			return none, ErrConflict
		}
		return recoveryFact{refused: true}, nil
	}
	switch e.Plan.Binding.Class {
	case SoftwareEffect:
		if len(p.Attestation) != 0 || len(p.ProviderKey) != 0 {
			return none, ErrInvalid
		}
		if len(p.Leaf) > 0 {
			if p.Isolation != nil {
				return none, ErrConflict
			}
			return recoveryFact{leaf: p.Leaf}, nil
		}
		if p.Isolation == nil {
			return none, ErrUncertain
		}
		if e.State == EffectIsolated {
			return none, ErrConflict
		}
		return recoveryFact{isolation: p.Isolation}, nil
	case ProviderEffect:
		if p.Isolation != nil || len(p.ProviderKey) != ed25519.PublicKeySize || sha256.Sum256(p.ProviderKey) != e.Plan.Binding.Provider || len(p.Attestation) != ed25519.SignatureSize {
			return none, ErrInvalid
		}
		var fingerprint Digest
		if len(p.Leaf) > 0 {
			fingerprint = sha256.Sum256(p.Leaf)
		}
		if !ed25519.Verify(p.ProviderKey, ProviderStatement(e.Commitment, fingerprint), p.Attestation) {
			return none, ErrConflict
		}
		return recoveryFact{leaf: p.Leaf, refused: len(p.Leaf) == 0}, nil
	case TransactionalEffect:
		if p.Isolation != nil || len(p.Leaf) != 0 || len(p.Attestation) != 0 || len(p.ProviderKey) != 0 {
			return none, ErrInvalid
		}
		fact, err := g.observeAppend(e)
		if err != nil {
			return none, err
		}
		return recoveryFact{leaf: fact.Payload, refused: fact.Sealed}, nil
	default:
		return none, ErrStore
	}
}

// Reconcile runs only under exclusive offline ownership with all producers
// excluded. It compares the exact operation, revision and attribution.
// An identical request returns the previously journaled conclusion.
// A new observation can prove issuance after isolation, but never removes
// the conservative CRL prohibition.
func (g *Guard) Reconcile(s *Store, p RecoveryProof) (Observation, error) {
	var none Observation
	if g == nil || s == nil || s.effects.Load() != g || !validID(p.ID) || !present(p.Commitment) ||
		!present(p.Actor) || !present(p.Exclusion) || !present(p.Proof) || !validCounter(p.Version) ||
		p.Authority != s.config.Site.Authority || p.Epoch != s.config.Epoch ||
		len(p.Leaf) > maxDER || len(p.ProviderKey) > ed25519.PublicKeySize || len(p.Attestation) > ed25519.SignatureSize {
		return none, ErrInvalid
	}
	g.mu.Lock()
	if g.closed || g.maintenance || len(g.running) > 0 || len(g.queue) > 0 {
		g.mu.Unlock()
		return none, ErrBusy
	}
	g.maintenance = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); g.maintenance = false; g.signal(); g.mu.Unlock() }()
	for _, peer := range g.stores {
		if peer.effects.Load() != g {
			return none, ErrClosed
		}
		if err := peer.run(false, func(tx transaction) error { return g.checkDomains(peer, tx) }); err != nil {
			return none, err
		}
	}
	e, v, err := g.lookup(s, p.ID)
	if err != nil {
		return none, err
	}
	head, err := s.CurrentRevision()
	if err != nil {
		return none, err
	}
	if head != p.Expected || e.Commitment != p.Commitment {
		return none, ErrConflict
	}
	proof := publicHash(p)
	if !present(proof) {
		return none, ErrInvalid
	}
	if prior, err := s.reconciliation(p.ID, proof); err != ErrMissing {
		return prior, err
	}
	if e.Version != p.Version || (e.State != EffectUncertain && e.State != EffectIsolated) {
		return none, ErrConflict
	}
	fact, err := g.resolve(e, p)
	if err != nil {
		return none, err
	}
	if len(fact.leaf) > 0 {
		chain, err := s.LoadPath(v.Request.Path)
		if err != nil {
			return none, err
		}
		if err = verifyResult(v.Request, chain, fact.leaf, e.At); err != nil {
			return none, err
		}
	}
	err = s.runReconciliation(func(tx transaction) error {
		current, err := s.effect(tx, v)
		if err != nil {
			return err
		}
		rev, _, err := s.active(tx)
		if err != nil {
			return err
		}
		if rev != p.Expected || current.Commitment != p.Commitment || current.Version != p.Version {
			return ErrConflict
		}
		current.Recovery = proof
		switch {
		case fact.refused:
			err = s.rejectEffect(tx, current, v)
		case len(fact.leaf) > 0:
			err = s.acceptResult(tx, current, fact.leaf)
		case fact.isolation != nil:
			err = s.isolate(tx, current, v, *fact.isolation, p.Expected)
		default:
			return ErrUncertain
		}
		if err != nil {
			return err
		}
		// Retain proof references and attribution without duplicating the DER.
		record := recoveryRecord{
			Authority: p.Authority, Epoch: p.Epoch, Revision: rev, Actor: p.Actor,
			Proof: p.Proof, Exclusion: p.Exclusion, Commitment: e.Commitment,
			Evidence: proof, Version: p.Version + 1,
		}
		return insert(tx, s.config.index("effect-recovery", p.ID[:], proof[:]), record)
	})
	if err != nil {
		return none, err
	}
	return s.reconciliation(p.ID, proof)
}

type recoveryRecord struct {
	Authority  uuid.UUID
	Epoch      uint64
	Revision   Revision
	Actor      Digest
	Proof      Digest
	Exclusion  Digest
	Commitment Digest
	Evidence   Digest
	Version    uint64
}

func (s *Store) reconciliation(id uuid.UUID, proof Digest) (Observation, error) {
	var out Observation
	err := s.run(false, func(tx transaction) error {
		record, err := read[recoveryRecord](tx, s.config.index("effect-recovery", id[:], proof[:]))
		if err != nil {
			return err
		}
		if record.Authority != s.config.Site.Authority || record.Evidence != proof || !validCounter(record.Version) {
			return ErrStore
		}
		e, err := read[effectRecord](tx, s.config.index("effect-audit", id[:], number(record.Version)))
		if err != nil || e.Plan.ID != id || e.Commitment != record.Commitment || e.Recovery != proof {
			return ErrStore
		}
		mark, err := read[Digest](tx, s.config.index("effect-step", id[:], number(record.Version)))
		if err != nil || mark != publicHash(e) {
			return ErrStore
		}
		out = e.Observation
		return nil
	})
	return out, err
}

func (s *Store) isolate(tx transaction, e effectRecord, v Reservation, r RevocationRequest, head Revision) error {
	if !r.valid() || r.Authority != s.config.Site.Authority || r.Epoch != s.config.Epoch ||
		r.Revision != head.Number || r.Issuance != v.ID || r.Reason != 6 || r.At.After(s.now().UTC()) ||
		r.At.Before(e.At.Truncate(time.Second)) {
		return ErrInvalid
	}
	if err := s.recordDecision(tx, r, v, Digest{}, true); err != nil {
		return err
	}
	e.State = EffectIsolated
	return s.saveEffect(tx, e)
}
