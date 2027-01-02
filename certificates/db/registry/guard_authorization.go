// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/google/uuid"
)

// Authorization is built only by a trusted, authenticated protocol adapter.
// It must validate proof, ownership and the final rendered profile first,
// including all subject identifiers and usages. Original is the exact
// request it authorized, not a lookup by serial. The two resolved policies
// are those of the initial mandate and the revision passed to Describe.
// Never decode this object from a client. No bearer credential is retained.
type Authorization struct {
	Original Request
	Facts    decision.Request
	Initial  decision.Policy
	Current  decision.Policy
}

func subjectAlgorithm(spki []byte) (decision.Algorithm, error) {
	if key, err := mlkem.ParseSPKI(spki); err == nil {
		return decision.Algorithm{Name: string(key.Profile())}, nil
	}
	if key, err := compositekem.ParseSPKI(spki); err == nil {
		return decision.Algorithm{Name: string(key.Profile())}, nil
	}
	_, profile, err := decision.ParseSigningKey(spki)
	return profile, err
}

func certificateProfile(leaf *x509.Certificate) (decision.Profile, error) {
	alg, err := subjectAlgorithm(leaf.RawSubjectPublicKeyInfo)
	mask, ok := decision.ExtendedUsages(leaf.ExtKeyUsage)
	if err != nil || !ok || len(leaf.UnknownExtKeyUsage) > 0 {
		return decision.Profile{}, ErrInvalid
	}
	return decision.Profile{Algorithm: alg, Usage: leaf.KeyUsage, Extended: mask}, nil
}

func (f *Footprint) authorize(a Authorization) error {
	r := f.reserved.Request
	facts := a.Facts
	if !a.Original.valid() || publicHash(a.Original) != publicHash(r) || !facts.Authorized ||
		facts.Scope.Generation != r.Path.Generation ||
		r.Assignment.Valid() && facts.Scope.Population != r.Assignment.EffectivePopulation() || sha256.Sum256([]byte(facts.Scope.Provisioner)) != r.Provisioner ||
		len(facts.Scope.Population) > MaxProvisionerBytes || len(facts.Scope.Provisioner) > MaxProvisionerBytes || len(facts.Account) > MaxProvisionerBytes ||
		(r.Previous == uuid.Nil) != (facts.Previous == nil) {
		return ErrConflict
	}
	switch r.Protocol {
	case Native, RA:
		if facts.Scope.Protocol != decision.Native || facts.Account != "" {
			return ErrConflict
		}
	case ACME:
		if facts.Scope.Protocol != decision.ACME || sha256.Sum256([]byte(facts.Account)) != r.Account {
			return ErrConflict
		}
	default:
		return ErrInvalid
	}
	cert, err := x509.ParseCertificate(f.chain.DER[len(f.chain.DER)-1])
	if err != nil || checkProfile(cert, facts.Scope.Signer) != nil {
		return ErrConflict
	}
	alg, err := subjectAlgorithm(r.SPKI)
	if err != nil || facts.Scope.Subject.Algorithm != alg {
		return ErrConflict
	}
	if facts.Previous != nil {
		value := *facts.Previous
		facts.Previous = &value
		if err := f.checkPrevious(&value); err != nil {
			return err
		}
	}
	a.Initial = a.Initial.Clone()
	a.Current = a.Current.Clone()
	// Time is never an adapter input. Initial and current exceptions are
	// evaluated again at the transaction boundary with the store clock.
	facts.Now = time.Time{}
	a.Facts = facts
	a.Original = r
	f.authorization = a
	f.plan.Authorization = publicHash(a)
	f.plan.Subject = facts.Scope.Subject
	if !present(f.plan.Authorization) {
		return ErrInvalid
	}
	return nil
}

func (f *Footprint) checkPrevious(old *decision.Predecessor) error {
	s := f.store
	r := f.reserved.Request
	var previous Reservation
	var result Result
	err := s.run(false, func(tx transaction) error {
		var err error
		previous, err = s.reservation(tx, r.Previous)
		if err != nil {
			return err
		}
		result, err = s.result(tx, r.Previous)
		return err
	})
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(result.Leaf)
	if err != nil {
		return ErrStore
	}
	profile, err := certificateProfile(cert)
	if err != nil || old.Subject != profile || old.Generation != previous.Request.Path.Generation ||
		!old.NotBefore.Equal(cert.NotBefore) || !old.NotAfter.Equal(cert.NotAfter) {
		return ErrConflict
	}
	relation, err := decision.CompareSubjectKeys(f.keys[f.subject+1], f.keys[f.subject])
	if err != nil || old.Relation != relation {
		return ErrConflict
	}
	return nil
}

func (f Footprint) permit(tx transaction, p Proposal, now time.Time) error {
	a := f.authorization
	facts := a.Facts
	r := f.reserved.Request
	if !present(f.plan.Authorization) || f.plan.Authorization != publicHash(a) {
		return ErrConflict
	}
	state := decision.Active
	if len(p.Spec.Issuers) > 0 {
		state = p.issuer(r.Path.Generation).State
	}
	if facts.State != state {
		return ErrConflict
	}
	if old := facts.Previous; old != nil {
		status := decision.Current
		_, err := f.store.crlDecision(tx, r.Previous)
		if err == nil {
			status = decision.Revoked
		} else if err != ErrMissing {
			return err
		}
		if status != old.Status {
			return ErrConflict
		}
	}
	outcome, destination, err := f.store.evaluateGroups(tx, a, r.PopulationNotBefore, r.PopulationNotAfter, now)
	if err != nil {
		return err
	}
	if validID(r.Assignment.Group) && !outcome.NotAfter.Equal(r.PopulationNotAfter) {
		return ErrConflict
	}
	if !outcome.Allowed() || Operation(outcome.Operation) != r.Operation {
		return ErrConflict
	}
	if f.issuedDecisions != nil {
		f.issuedDecisions.Current = recordedDecision(outcome)
		if destination.Allowed() {
			d := recordedDecision(destination)
			f.issuedDecisions.Destination = &d
		}
	}
	return nil
}
