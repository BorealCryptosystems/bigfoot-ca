// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"github.com/google/uuid"
	"strings"
)

// initialGroups is an administrative projection. It never scans the leaf
// population or writes a new membership. A collision is resolved by stable
// scoped IDs, never by granting rights from another provisioner.
func (s *Store) initialGroups(tx transaction, rev Revision) (PopulationCatalog, error) {
	c := defaultCatalog(s.AuthorityID())
	seen := map[uuid.UUID]bool{}
	counts := map[string]int{"default": 1}
	for present(rev.Candidate) {
		p, err := s.proposal(tx, rev.Candidate)
		if err != nil || p.Expected >= rev.Number {
			return PopulationCatalog{}, ErrStore
		}
		for _, b := range p.Spec.Bindings {
			if b.EffectivePopulation() == "all" {
				continue
			}
			req := Request{Protocol: b.Protocol, Provisioner: sha256.Sum256([]byte(b.Provisioner)), Assignment: Assignment{Population: b.Population}}
			id := legacyGroup(c.Authority, req)
			if seen[id] {
				continue
			}
			seen[id] = true
			counts[b.Population]++
			c.Groups = append(c.Groups, CertificateGroup{
				ID: id, Name: b.Population, State: GroupDisabled,
				Access: []GroupAccess{{Protocol: b.Protocol, Provisioner: b.Provisioner, Binding: b.Population}},
			})
		}
		rev = Revision{Number: p.Expected, Candidate: p.Previous}
	}
	for i := 1; i < len(c.Groups); i++ {
		g := &c.Groups[i]
		if !ValidGroupName(g.Name) || strings.HasPrefix(g.Name, "legacy-") || counts[g.Name] > 1 {
			g.Name = "legacy-" + g.ID.String()
		}
	}
	return c, nil
}

// administrativeGroups resolves the historical aliases only before the
// first catalog is installed. Ordinary issuance does not traverse history.
func (s *Store) administrativeGroups(tx transaction) (PopulationRevision, PopulationCatalog, error) {
	head, c, err := s.currentGroups(tx)
	if err != nil || present(head.Digest) {
		return head, c, err
	}
	rev, _, err := s.active(tx)
	if err != nil {
		return head, c, err
	}
	c, err = s.initialGroups(tx, rev)
	return head, c, err
}
