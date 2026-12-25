// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"slices"
)

func (p *publicationPlan) stageContinuity(ctx context.Context, der []byte) (Digest, error) {
	r, s := p.auth.Reservation, p.store
	if err := s.verifyCRL(p.scope, r, der, s.now().UTC()); err != nil {
		return Digest{}, ErrUncertain
	}
	fp := sha256.Sum256(der)
	_, err := p.admit(ctx, false, true, func(tx transaction) error {
		d, err := s.continuityDraft(tx, r.Owner.Generation, p.auth.Candidate)
		if err != nil || d.Reservation != r || present(d.Staged) || present(d.Abandoned) || !currentList(der, s.now().UTC()) {
			return ErrConflict
		}
		if err = s.saveList(tx, der); err != nil {
			return err
		}
		d.Staged = fp
		return s.saveDraft(tx, d)
	})
	if err != nil {
		return Digest{}, ErrUncertain
	}
	return fp, nil
}

func (p *publicationPlan) readContinuity(ctx context.Context, rawURL string) ([]byte, error) {
	if !slices.Contains(p.scope.urls(), rawURL) {
		return nil, ErrConflict
	}
	r, s := p.auth.Reservation, p.store
	var der []byte
	_, err := p.admit(ctx, false, false, func(tx transaction) error {
		d, err := s.continuityDraft(tx, r.Owner.Generation, p.auth.Candidate)
		if err != nil || d.Reservation != r || !present(d.Staged) || present(d.Abandoned) {
			return ErrConflict
		}
		der, err = s.loadList(tx, d.Staged)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err = s.verifyCRL(p.scope, r, der, s.now().UTC()); err != nil {
		return nil, err
	}
	return der, nil
}

func (p *publicationPlan) confirmContinuity(ctx context.Context, observed map[string][]byte) error {
	r, s := p.auth.Reservation, p.store
	der, err := p.readContinuity(ctx, p.scope.IDP)
	if err != nil {
		return err
	}
	if err = matchObserved(p.scope, observed, der); err != nil {
		return err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return ErrStore
	}
	fp := sha256.Sum256(der)
	_, err = p.admit(ctx, false, true, func(tx transaction) error {
		d, err := s.continuityDraft(tx, r.Owner.Generation, p.auth.Candidate)
		if err != nil || d.Reservation != r || d.Staged != fp || present(d.Abandoned) ||
			d.Proof != (CRLProof{}) || !currentList(der, s.now().UTC()) {
			return ErrConflict
		}
		d.Proof = CRLProof{
			Number: r.Number, Fingerprint: fp, Covered: r.Sequence, Owner: r.Owner, ThisUpdate: list.ThisUpdate.UTC(),
			NextUpdate: list.NextUpdate.UTC(), Reservation: publicHash(r), Authorization: p.hash,
		}
		return s.saveDraft(tx, d)
	})
	return err
}
