// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

// PopulationError carries a privileged decision. Only the code is safe to
// log. Adapters must filter any further details for the authenticated caller.
type PopulationError struct {
	Code     string
	Decision decision.PopulationDecision
}

func (e *PopulationError) Error() string { return e.Code }
func (e *PopulationError) Unwrap() error { return ErrConflict }

func populationDenied(code string) error { return &PopulationError{Code: code} }

// PopulationTime returns the authority clock for an initial evaluation.
// The guard independently checks the clock again at commitment.
func (s *Store) PopulationTime() time.Time { return s.now().UTC() }

// GroupState describes membership administration. An inactive group keeps
// existing members and their lifecycle policy, but cannot receive new ones.
type GroupState string

const (
	GroupActive   GroupState = "active"
	GroupDisabled GroupState = "disabled"
	GroupArchived GroupState = "archived"
)

// GroupAccess narrows an authenticated binding. Binding is the historical
// policy scope, including the literal "all" for its default.
type GroupAccess struct {
	Protocol    Protocol `json:"protocol"`
	Provisioner string   `json:"provisioner"`
	Binding     string   `json:"binding"`
}

// CertificateGroup contains no list of leaves or principals. ID is stable
// across renames, generation changes and subsequent policy versions.
type CertificateGroup struct {
	ID          uuid.UUID                  `json:"id"`
	Name        string                     `json:"name"`
	Description string                     `json:"description,omitempty"`
	State       GroupState                 `json:"state"`
	Access      []GroupAccess              `json:"access,omitempty"`
	Policy      *decision.PopulationPolicy `json:"policy,omitempty"`
}

// PopulationCatalog is an administrative snapshot. A nil policy preserves
// the original authorization checks, including any issuer restrictions.
type PopulationCatalog struct {
	Authority    uuid.UUID              `json:"authority"`
	Groups       []CertificateGroup     `json:"groups"`
	Restrictions []decision.Restriction `json:"restrictions,omitempty"`
	Exceptions   []decision.Exemption   `json:"exceptions,omitempty"`
}

// DefaultGroupID is defined by the logical authority from initialization,
// including for sites created before per-certificate groups were available.
// The UUID uses the SHA-256 name-based layout reserved for UUID version 8.
func DefaultGroupID(authority uuid.UUID) uuid.UUID {
	return uuid.NewHash(sha256.New(), authority, []byte("bigfoot/issuer/default-group/v1"), 8)
}

func defaultCatalog(authority uuid.UUID) PopulationCatalog {
	return PopulationCatalog{
		Authority: authority,
		Groups: []CertificateGroup{{
			ID:    DefaultGroupID(authority),
			Name:  "default",
			State: GroupActive,
		}},
	}
}

func (c PopulationCatalog) group(id uuid.UUID) (CertificateGroup, error) {
	for _, g := range c.Groups {
		if g.ID == id {
			return g, nil
		}
	}
	return CertificateGroup{}, populationDenied("GROUP_UNKNOWN")
}

func (c PopulationCatalog) named(name string) (CertificateGroup, error) {
	if name == "" {
		return c.group(DefaultGroupID(c.Authority))
	}
	for _, g := range c.Groups {
		if g.Name == name {
			return g, nil
		}
	}
	return CertificateGroup{}, populationDenied("GROUP_UNKNOWN")
}

func (g CertificateGroup) permits(b IssuerBinding, def uuid.UUID) bool {
	if g.State != GroupActive {
		return false
	}
	if g.ID == def && len(g.Access) == 0 {
		return true
	}
	for _, access := range g.Access {
		if access.Provisioner == b.Provisioner && access.Protocol == b.Protocol && access.Binding == b.EffectivePopulation() {
			return true
		}
	}
	return false
}

func (c PopulationCatalog) rules(g CertificateGroup) decision.PopulationRules {
	rules := decision.PopulationRules{Policy: g.Policy, Restrictions: c.Restrictions}
	for _, e := range c.Exceptions {
		if e.Group == "" || e.Group == g.ID.String() {
			rules.Exceptions = append(rules.Exceptions, e)
		}
	}
	return rules
}

func groupText(s string) bool {
	return s != "" && utf8.ValidString(s) && len(s) <= 4096 && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (c PopulationCatalog) validate() error {
	if !validID(c.Authority) {
		return ErrInvalid
	}
	def := DefaultGroupID(c.Authority)
	names := map[string]bool{}
	ids := map[string]bool{}
	for _, g := range c.Groups {
		if !validID(g.ID) || !ValidGroupName(g.Name) ||
			names[g.Name] || ids[g.ID.String()] || g.Description != "" && !groupText(g.Description) {
			return ErrInvalid
		}
		if (g.ID == def) != (g.Name == "default") || g.ID == def && g.State != GroupActive {
			return ErrConflict
		}
		if g.State != GroupActive && g.State != GroupDisabled && g.State != GroupArchived {
			return ErrInvalid
		}
		names[g.Name] = true
		ids[g.ID.String()] = true
		seen := map[GroupAccess]bool{}
		for _, a := range g.Access {
			if seen[a] || a.Protocol != Native && a.Protocol != RA && a.Protocol != ACME ||
				!validProvisioner(a.Binding) || !validProvisioner(a.Provisioner) {
				return ErrInvalid
			}
			seen[a] = true
		}
		if g.Policy != nil && g.Policy.Group != g.ID.String() {
			return ErrInvalid
		}
		if err := decision.ValidatePopulationRules(c.rules(g)); err != nil {
			return errors.Join(ErrInvalid, err)
		}
	}
	if !ids[def.String()] {
		return ErrConflict
	}
	for _, r := range c.Restrictions {
		if r.Group != "" && !ids[r.Group] {
			return ErrInvalid
		}
	}
	seen := map[string]bool{}
	for _, e := range c.Exceptions {
		if seen[e.ID] || e.Group != "" && !ids[e.Group] {
			return ErrInvalid
		}
		seen[e.ID] = true
	}
	return nil
}

// PopulationRevision is the authority-local order of administrative changes.
// Digest commits to the approved input, not to a mutable group name.
type PopulationRevision struct {
	Number uint64 `json:"number"`
	Digest Digest `json:"digest"`
}

func (s *Store) populationHead(tx transaction) (PopulationRevision, error) {
	head, err := read[PopulationRevision](tx, s.config.index("group-head"))
	if err == ErrMissing {
		if requireAbsent(tx, s.config.index("group-version", number(1))) != nil {
			return PopulationRevision{}, ErrStore
		}
		return PopulationRevision{}, nil
	}
	if err != nil || !validCounter(head.Number) || !present(head.Digest) {
		return PopulationRevision{}, ErrStore
	}
	d, err := read[Digest](tx, s.config.index("group-version", number(head.Number)))
	if err != nil || d != head.Digest || requireAbsent(tx, s.config.index("group-version", number(head.Number+1))) != nil {
		return PopulationRevision{}, ErrStore
	}
	return head, nil
}

func (s *Store) currentGroups(tx transaction) (PopulationRevision, PopulationCatalog, error) {
	head, err := s.populationHead(tx)
	if err != nil {
		return PopulationRevision{}, PopulationCatalog{}, err
	}
	if head.Number == 0 {
		return head, defaultCatalog(s.AuthorityID()), nil
	}
	c, err := s.catalogAt(tx, head.Digest)
	return head, c, err
}

// CertificateGroups returns a private snapshot to an authorized operator.
// The copy carries no credentials and confers no right to sign.
func (s *Store) CertificateGroups() (PopulationRevision, PopulationCatalog, error) {
	var head PopulationRevision
	var catalog PopulationCatalog
	err := s.run(false, func(tx transaction) error {
		var err error
		head, catalog, err = s.administrativeGroups(tx)
		return err
	})
	if err != nil {
		return PopulationRevision{}, PopulationCatalog{}, fmt.Errorf("read certificate groups: %w", err)
	}
	return head, catalog, nil
}

// ValidGroupName accepts an explicit group name, including "default".
// "all" is reserved for the historical provisioner scope.
func ValidGroupName(name string) bool {
	_, err := uuid.Parse(name)
	return err != nil && name != "all" && validProvisioner(name) && !strings.ContainsRune(name, utf8.RuneError)
}

// catalogAt verifies the immutable catalog selected by the approved plan.
func (s *Store) catalogAt(tx transaction, ref Digest) (PopulationCatalog, error) {
	v, err := s.populationPlan(tx, ref)
	id := v.Catalog
	if err != nil {
		return PopulationCatalog{}, ErrStore
	}
	c, err := readObject[PopulationCatalog](tx, s.config.index("group-catalog", id[:]))
	if err != nil || c.Authority != s.AuthorityID() || c.validate() != nil {
		return PopulationCatalog{}, ErrStore
	}
	got, err := hashJSON("bigfoot/group-catalog/v1", c)
	if err != nil || id != got {
		return PopulationCatalog{}, ErrStore
	}
	return c, nil
}
