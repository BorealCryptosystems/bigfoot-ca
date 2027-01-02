// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"io"
	"slices"

	"github.com/google/uuid"
)

// observeActivation returns only an already committed exact successor. It
// gives no permission to use its keys: each replica still needs CheckCurrent
// and its independent local catalog before serving that revision.
func (g *Guard) observeActivation(s *Store, a Activation) (Revision, error) {
	if a.Authority != s.AuthorityID() || a.Epoch != s.Epoch() || !present(a.Candidate) ||
		a.Signers == nil || a.OtherRoles == nil || len(a.Signers) > MaxPlanIssuers ||
		len(a.OtherRoles) > MaxPlanBindings || !validCounter(a.Expected.Number+1) {
		return Revision{}, ErrInvalid
	}
	var head Revision
	err := s.run(false, func(tx transaction) error {
		var err error
		head, err = read[Revision](tx, s.config.index("active-revision"))
		if err != nil {
			return err
		}
		if head.Number != a.Expected.Number+1 || head.Candidate != a.Candidate {
			return ErrConflict
		}
		q, err := s.proposal(tx, a.Candidate)
		if err != nil {
			return err
		}
		if q.Expected != a.Expected.Number || q.Previous != a.Expected.Candidate || q.Epoch != a.Epoch ||
			q.Approval != a.Approval || q.Policy != a.Policy || !exactDomains(g.domains, q.Participants) {
			return ErrConflict
		}
		p := activationPlan{input: a, proposal: q, signers: make(map[uuid.UUID]SignerBinding)}
		if err := p.collectRoles(); err != nil {
			return err
		}
		for _, binding := range a.Signers {
			v := q.issuer(binding.Path.Generation)
			if v.Path != binding.Path || v.KeyRef != binding.KeyRef || !present(binding.Provider) || p.signers[v.Path.Generation].Prove != nil || binding.Prove == nil {
				return ErrConflict
			}
			p.signers[v.Path.Generation] = binding
		}
		record, err := s.activationRecord(tx, head)
		if err != nil {
			return err
		}
		if !slices.Equal(record.Roles, p.roles) || record.Bindings != p.bindingDigest() {
			return ErrConflict
		}
		if len(a.PolicyDocument) > 0 {
			input, digest, err := openObject(tx, s.config.index("policy-document", q.Policy[:]))
			if err != nil || digest != sha256.Sum256(a.PolicyDocument) {
				return ErrConflict
			}
			if _, err = io.Copy(io.Discard, input); err != nil {
				return ErrConflict
			}
		}
		return nil
	})
	if err != nil {
		return Revision{}, err
	}
	return head, nil
}
