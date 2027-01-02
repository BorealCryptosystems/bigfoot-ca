// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"slices"
	"time"
)

// PolicyFinding identifies the approved version and rule needing attention.
// A finding is advisory, never an exception or an authorization.
type PolicyFinding struct {
	Group      string    `json:"group,omitempty"`
	Version    uint64    `json:"version,omitempty"`
	Window     string    `json:"window,omitempty"`
	Operation  Operation `json:"operation,omitempty"`
	Constraint string    `json:"constraint,omitempty"`
	Code       string    `json:"code"`
	At         time.Time `json:"at,omitzero"`
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func intersects(start, end time.Time) bool {
	return end.IsZero() || start.Before(end)
}

func subjectTarget(r Restriction, w Window, profile Algorithm) bool {
	return (slices.Contains(r.Roles, SubjectKey) || w.Operation == Rekey && slices.Contains(r.Roles, ReplacementKey)) &&
		r.matchesKey(profile) && r.Hash == ""
}

func relevantRule(r Restriction, group string, w Window, at time.Time) bool {
	return r.State != Unrestricted && (r.Group == "" || r.Group == group) &&
		(r.Generation == "" || w.Generation == PredecessorGeneration || r.Generation == w.Generation) &&
		slices.Contains(r.Operations, w.Operation) && intersects(later(at, later(w.Start, r.Start)), earlier(w.End, r.End))
}

// AuditPopulation reviews current and future windows. A nil issuer list
// means availability is unknown; a non-nil empty list means none are ready.
// Exception expiry is reported for every live or future grant so callers
// may choose their own advance-notice period.
func AuditPopulation(rules PopulationRules, at time.Time, availableGenerations []string) []PolicyFinding {
	if !validTime(at) || ValidatePopulationRules(rules) != nil {
		return []PolicyFinding{{Code: "INVALID_POLICY"}}
	}
	var out []PolicyFinding
	for _, g := range rules.Exceptions {
		if g.End.After(at) {
			out = append(out, PolicyFinding{Group: g.Group, Version: g.Version, Operation: g.Operation,
				Constraint: g.ID, Code: "EXCEPTION_EXPIRY", At: g.End.UTC()})
		}
	}
	p := rules.Policy
	if p == nil {
		return out
	}
	operationAvailable := map[Operation]bool{}
	for _, w := range p.Windows {
		start := later(w.Start, at)
		if !w.Allow || !intersects(start, w.End) {
			continue
		}
		emit := func(code, id string, when time.Time) {
			out = append(out, PolicyFinding{Group: p.Group, Version: p.Version, Operation: w.Operation,
				Window: w.ID, Constraint: id, Code: code, At: when.UTC()})
		}
		if w.Generation != PredecessorGeneration && availableGenerations != nil && !slices.Contains(availableGenerations, w.Generation) {
			emit("ISSUER_UNAVAILABLE", w.Generation, start)
			continue
		}
		if !intersects(start, w.Deadline) {
			emit("VALIDITY_EXHAUSTED", "", start)
			continue
		}
		available := false
		for _, r := range rules.Restrictions {
			if !relevantRule(r, p.Group, w, at) {
				continue
			}
			begins := later(start, r.Start)
			if r.State == Deprecated && !r.BlockAt.IsZero() {
				begins = later(begins, r.BlockAt)
			}
			if !intersects(begins, earlier(w.End, w.Deadline)) {
				continue
			}
			seen := false
			for _, profile := range w.Profiles {
				if !subjectTarget(r, w, profile) {
					continue
				}
				seen = true
				break
			}
			if seen {
				code := "PROFILE_RESTRICTION"
				if r.State == Prohibit {
					code = "PROFILE_PROHIBITED"
				}
				emit(code, r.ID, begins)
			}
		}
		for _, profile := range w.Profiles {
			if _, ok := rules.firstSubjectTime(w, profile, at, true); ok {
				available = true
				break
			}
		}
		if !available {
			for _, e := range rules.Exceptions {
				if e.WindowID == w.ID {
					if _, ok := rules.firstSubjectTime(intersectGrant(w, e), e.Profile, at, true); ok {
						available = true
						break
					}
				}
			}
		}
		if !available {
			emit("NO_ALLOWED_PROFILE", "", start)
		} else {
			operationAvailable[w.Operation] = true
		}
	}
	for _, op := range []Operation{Renew, Rekey} {
		if !operationAvailable[op] {
			out = append(out, PolicyFinding{Group: p.Group, Version: p.Version, Code: "NO_SUCCESSOR_WINDOW", Operation: op, At: at.UTC()})
		}
	}
	return out
}

// ObserveGroup includes a group with no members in the projection. Rules
// must come from the very same approved snapshot used for Add.
func (r *ExposureReport) ObserveGroup(group string, rules PopulationRules) error {
	if r == nil || r.failed || r.groups == nil || !identifier(group) ||
		rules.Policy != nil && rules.Policy.Group != group || ValidatePopulationRules(rules) != nil {
		if r != nil {
			r.failed = true
		}
		return ErrSelection
	}
	r.observeGroup(group, rules)
	return nil
}

func (r *ExposureReport) observeGroup(group string, rules PopulationRules) {
	if r.groups[group] {
		return
	}
	r.groups[group] = true
	s := &r.summary
	if r.focus != (Algorithm{}) {
		// A future issuer, ancestor or publication key cannot be inferred
		// from a leaf profile and group calendar alone.
		s.Indeterminate = true
	}
	for _, restriction := range rules.Restrictions {
		if restriction.Group != "" && restriction.Group != group || restriction.State == Unrestricted ||
			!intersects(s.At, restriction.End) {
			continue
		}
		if rules.Policy == nil {
			s.Indeterminate = true
			continue
		}
		for _, w := range rules.Policy.Windows {
			// A leaf can outlive the operation window which authorized it.
			// Do not require the window to overlap the start of the restriction.
			if !w.Allow || !intersects(s.At, w.End) || !intersects(w.Start, restriction.End) ||
				!slices.Contains(restriction.Operations, w.Operation) ||
				restriction.Generation != "" && w.Generation != PredecessorGeneration && restriction.Generation != w.Generation {
				continue
			}
			for _, role := range restriction.Roles {
				if role != SubjectKey && role != ReplacementKey {
					s.Indeterminate = true
				}
			}
			for _, profile := range w.Profiles {
				s.projectProfile(group, w, profile, restriction, rules.Exceptions)
			}
			for _, extra := range rules.Exceptions {
				if extra.WindowID == w.ID {
					s.projectProfile(group, intersectGrant(w, extra), extra.Profile, restriction, rules.Exceptions)
				}
			}
		}
	}
}

// An exception has two independent effects. It limits when the operation
// can take place and may impose a shorter lifetime on its result.
func intersectGrant(w Window, e Exemption) Window {
	w.Start = later(w.Start, e.Start)
	w.End = earlier(w.End, e.End)
	w.Deadline = earlier(w.Deadline, e.Deadline)
	if e.MaxSeconds > 0 && (w.MaxSeconds == 0 || e.MaxSeconds < w.MaxSeconds) {
		w.MaxSeconds = e.MaxSeconds
	}
	return w
}

func (s *ExposureSummary) projectProfile(group string, w Window, profile Algorithm, r Restriction, exceptions []Exemption) {
	if !subjectTarget(r, w, profile) {
		return
	}
	w.Start = later(s.At, w.Start)
	if w.Start.Before(r.Start) {
		// Operations are allowed until the cutover. Only the deadline and
		// maximum lifetime limit the validity of certificates already signed.
		before := w
		before.End = earlier(w.End, r.Start)
		s.projectWindowUntil(before, r.Start)
	}
	if r.State == Prohibit {
		return
	}
	w.Start = later(w.Start, r.Start)
	w.End = earlier(w.End, r.End)
	if r.State != Restrict {
		unrestricted := w
		unrestricted.End = earlier(w.End, r.BlockAt)
		s.projectWindowUntil(unrestricted, r.Start)
	}
	if r.State != Restrict && r.BlockAt.IsZero() {
		return
	}
	w.Start = later(w.Start, r.BlockAt)
	for _, e := range exceptions {
		if e.RestrictionID != r.ID || e.Operation != w.Operation || e.Profile != (Algorithm{}) && e.Profile != profile ||
			e.Group != "" && e.Group != group || e.Generation != "" && w.Generation != PredecessorGeneration && e.Generation != w.Generation {
			continue
		}
		s.projectWindowUntil(intersectGrant(w, e), r.Start)
	}
}

func (s *ExposureSummary) projectWindowUntil(w Window, exposureStart time.Time) {
	if !intersects(w.Start, w.End) || !intersects(w.Start, w.Deadline) {
		return
	}
	bound := w.Deadline
	if w.MaxSeconds > 0 && !w.End.IsZero() && w.MaxSeconds <= 253402300799-w.End.Unix() {
		bound = earlier(bound, time.Unix(w.End.Unix()+w.MaxSeconds, 0).UTC())
	}
	if bound.IsZero() {
		s.Indeterminate = true
	} else if !bound.Before(exposureStart) {
		s.FutureUntil = later(s.FutureUntil, bound.UTC())
	}
}
