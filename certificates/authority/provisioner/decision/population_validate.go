// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ErrPopulationRules is safe to report without disclosing the contents
// of an untrusted policy or any administrator's reason for an exception.
var ErrPopulationRules = errors.New("invalid or ambiguous population rules")

func canonicalGeneration(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func exactFingerprint(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func wholeSecond(t time.Time) bool {
	return validTime(t) && t.Nanosecond() == 0
}

func validInterval(start, end time.Time) bool {
	return (start.IsZero() || wholeSecond(start)) && (end.IsZero() || wholeSecond(end)) &&
		(start.IsZero() || end.IsZero() || start.Before(end))
}

func inInterval(t, start, end time.Time) bool {
	return (start.IsZero() || !t.Before(start)) && (end.IsZero() || t.Before(end))
}

func validCeiling(start, deadline time.Time, seconds int64) bool {
	// A larger period could never fit between two representable dates.
	const maxSpan = 315537897599 // 0001-01-01 through 9999-12-31 (UTC)
	return seconds >= 0 && seconds <= maxSpan &&
		(deadline.IsZero() || wholeSecond(deadline) && (start.IsZero() || deadline.After(start)))
}

func leafOperation(op Operation) bool {
	return op == Issue || op == Renew || op == Rekey
}

func validKeyAlgorithm(a Algorithm) bool {
	return a.signing() || a.kem()
}

func validWindow(w Window) bool {
	if !identifier(w.ID) || !leafOperation(w.Operation) || !validInterval(w.Start, w.End) ||
		!validCeiling(w.Start, w.Deadline, w.MaxSeconds) {
		return false
	}
	if !w.Allow {
		return w.Generation == "" && len(w.Profiles) == 0 && w.Deadline.IsZero() &&
			w.MaxSeconds == 0 && !w.AllowProfileException
	}
	if len(w.Profiles) == 0 || !(canonicalGeneration(w.Generation) ||
		w.Operation != Issue && w.Generation == PredecessorGeneration) {
		return false
	}
	seen := make(map[Algorithm]bool, len(w.Profiles))
	for _, a := range w.Profiles {
		if !validKeyAlgorithm(a) || seen[a] {
			return false
		}
		seen[a] = true
	}
	return true
}

// ValidatePopulationPolicy checks syntax, exact profiles and disjoint windows
// without changing the approved order. An empty policy denies all operations.
// Resolve issuer availability and operator entitlements at the authority.
func ValidatePopulationPolicy(p PopulationPolicy) error {
	if !identifier(p.Group) || p.Version == 0 {
		return ErrPopulationRules
	}
	seen := make(map[string]bool, len(p.Windows))
	order := make([]int, len(p.Windows))
	for i, w := range p.Windows {
		if !validWindow(w) || seen[w.ID] {
			return ErrPopulationRules
		}
		seen[w.ID] = true
		order[i] = i
	}
	slices.SortFunc(order, func(i, j int) int {
		return p.Windows[i].Start.Compare(p.Windows[j].Start)
	})
	last := make(map[Operation]time.Time)
	for _, i := range order {
		w := p.Windows[i]
		if end, found := last[w.Operation]; found && (end.IsZero() || w.Start.Before(end)) {
			return ErrPopulationRules
		}
		last[w.Operation] = w.End
	}
	return nil
}

func validRole(r CryptoRole) bool {
	switch r {
	case SubjectKey, HolderProof, ReplacementKey, CertificateSignature, IssuerKey, ChainSignature,
		TrustAnchor, CRLSignature, HistoricalVerification:
		return true
	default:
		return false
	}
}

func validRestriction(r Restriction) bool {
	if !identifier(r.ID) || r.Version == 0 || !identifier(r.Author) || !identifier(r.Reason) ||
		r.Reference != "" && !identifier(r.Reference) || r.Group != "" && !identifier(r.Group) ||
		r.Generation != "" && !canonicalGeneration(r.Generation) ||
		len(r.Operations) == 0 || len(r.Roles) == 0 || !validInterval(r.Start, r.End) ||
		!r.validSelectors() {
		return false
	}
	for i, op := range r.Operations {
		if !leafOperation(op) && op != PublishCRL || slices.Contains(r.Operations[:i], op) {
			return false
		}
	}
	for i, role := range r.Roles {
		if !validRole(role) || slices.Contains(r.Roles[:i], role) {
			return false
		}
	}
	if !r.BlockAt.IsZero() && (r.State != Deprecated || !wholeSecond(r.BlockAt) ||
		!inInterval(r.BlockAt, r.Start, r.End)) {
		return false
	}
	switch r.State {
	case Restrict:
		return true
	case Deprecated:
		return !r.AllowException || !r.BlockAt.IsZero()
	case Unrestricted, Watch, Prohibit:
		return !r.AllowException
	default:
		return false
	}
}

func validExemption(e Exemption) bool {
	return identifier(e.ID) && e.Version != 0 && identifier(e.Author) && identifier(e.Reason) &&
		identifier(e.Approver) && (e.Reference == "" || identifier(e.Reference)) &&
		(e.Group == "" || identifier(e.Group)) && (e.Generation == "" || canonicalGeneration(e.Generation)) &&
		(e.PredecessorSHA256 == "" || (e.Operation == Renew || e.Operation == Rekey) && exactFingerprint(e.PredecessorSHA256)) &&
		(e.Profile == (Algorithm{}) || validKeyAlgorithm(e.Profile)) &&
		(leafOperation(e.Operation) || e.Operation == PublishCRL && e.PredecessorSHA256 == "" &&
			e.Profile == (Algorithm{}) && e.MaxSeconds == 0 && e.Deadline.IsZero()) &&
		(e.RestrictionID == "") != (e.WindowID == "") && wholeSecond(e.Start) && wholeSecond(e.End) &&
		e.Start.Before(e.End) && validCeiling(e.Start, e.Deadline, e.MaxSeconds)
}

func compatible(e Exemption, r Restriction) bool {
	return r.AllowException && e.TargetVersion == r.Version &&
		slices.Contains(r.Operations, e.Operation) &&
		(e.Group == "" || r.Group == "" || e.Group == r.Group) &&
		(e.Generation == "" || r.Generation == "" || e.Generation == r.Generation) &&
		(r.End.IsZero() || e.Start.Before(r.End)) &&
		(r.Start.IsZero() || r.Start.Before(e.End)) && (r.BlockAt.IsZero() || r.BlockAt.Before(e.End))
}

func compatibleWindow(e Exemption, p *PopulationPolicy, w Window) bool {
	return p != nil && e.Group == p.Group && w.AllowProfileException && e.TargetVersion == p.Version &&
		e.Operation == w.Operation && e.Profile != (Algorithm{}) && !slices.Contains(w.Profiles, e.Profile) &&
		(e.Generation == "" || w.Generation == PredecessorGeneration || w.Generation == e.Generation) &&
		(w.End.IsZero() || e.Start.Before(w.End)) && (w.Start.IsZero() || w.Start.Before(e.End))
}

// ValidateRestrictions validates a shared set of restrictions and their
// exceptions independently of group-local windows.
func ValidateRestrictions(restrictions []Restriction, exceptions []Exemption) error {
	return ValidatePopulationRules(PopulationRules{Restrictions: restrictions, Exceptions: exceptions})
}

// ValidatePopulationRules verifies the resolved set, including exception
// references and their exact target versions. Replacing a target requires
// explicit reapproval of its exceptions.
func ValidatePopulationRules(rules PopulationRules) error {
	windows := make(map[string]Window)
	if p := rules.Policy; p != nil {
		if err := ValidatePopulationPolicy(*p); err != nil {
			return err
		}
		for _, w := range p.Windows {
			windows[w.ID] = w
		}
	}
	restrictions := make(map[string]Restriction, len(rules.Restrictions))
	for _, r := range rules.Restrictions {
		if !validRestriction(r) || restrictions[r.ID].Version != 0 {
			return ErrPopulationRules
		}
		restrictions[r.ID] = r
	}
	seen := make(map[string]bool, len(rules.Exceptions))
	for _, e := range rules.Exceptions {
		if !validExemption(e) || seen[e.ID] {
			return ErrPopulationRules
		}
		seen[e.ID] = true
		if e.RestrictionID != "" {
			if !compatible(e, restrictions[e.RestrictionID]) {
				return ErrPopulationRules
			}
		} else if !compatibleWindow(e, rules.Policy, windows[e.WindowID]) {
			return ErrPopulationRules
		}
	}
	return checkExemptionScopes(rules.Exceptions)
}

// A missing dimension is a wildcard. For each pair of selector shapes,
// only their common dimensions need to match. At most 16 shapes exist.
// Sorting by start and projecting onto the shared dimensions avoids a
// quadratic scan of a large set of individual, concurrent grants.
type exemptionScope struct {
	restriction string
	window      string
	op          Operation
	group       string
	generation  string
	profile     Algorithm
	fingerprint string
}

const (
	byGroup = 1 << iota
	byGeneration
	byProfile
	byCertificate
	shapeCount
)

func (e Exemption) shape() int {
	mask := 0
	if e.Group != "" {
		mask |= byGroup
	}
	if e.Generation != "" {
		mask |= byGeneration
	}
	if e.Profile != (Algorithm{}) {
		mask |= byProfile
	}
	if e.PredecessorSHA256 != "" {
		mask |= byCertificate
	}
	return mask
}

func (e Exemption) scope(mask int) exemptionScope {
	s := exemptionScope{restriction: e.RestrictionID, window: e.WindowID, op: e.Operation}
	if mask&byGroup != 0 {
		s.group = e.Group
	}
	if mask&byGeneration != 0 {
		s.generation = e.Generation
	}
	if mask&byProfile != 0 {
		s.profile = e.Profile
	}
	if mask&byCertificate != 0 {
		s.fingerprint = e.PredecessorSHA256
	}
	return s
}

func checkExemptionScopes(grants []Exemption) error {
	if len(grants) < 2 {
		return nil
	}
	order := make([]int, len(grants))
	for i := range grants {
		order[i] = i
	}
	slices.SortFunc(order, func(i, j int) int {
		return grants[i].Start.Compare(grants[j].Start)
	})
	var present [shapeCount]bool
	for _, e := range grants {
		present[e.shape()] = true
	}
	for mask, used := range present {
		if !used {
			continue
		}
		// Project all previous grants onto the fields specified by this
		// class. Only a previous grant from this class is inserted. Earlier
		// items of any other shape are covered in that shape's pass.
		var active [shapeCount]map[exemptionScope]time.Time
		for shape, exists := range present {
			if exists && active[mask&shape] == nil {
				active[mask&shape] = make(map[exemptionScope]time.Time)
			}
		}
		for _, i := range order {
			e := grants[i]
			shape := e.shape()
			if e.Start.Before(active[mask&shape][e.scope(mask&shape)]) {
				return ErrPopulationRules
			}
			if mask != shape {
				continue
			}
			for projection, ends := range active {
				if ends == nil {
					continue
				}
				key := e.scope(projection)
				if ends[key].Before(e.End) {
					ends[key] = e.End
				}
			}
		}
	}
	return nil
}
