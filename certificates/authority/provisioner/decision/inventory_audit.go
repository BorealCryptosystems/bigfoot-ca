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
		blocked := map[Algorithm]bool{}
		for _, r := range rules.Restrictions {
			if !relevantRule(r, p.Group, w, at) {
				continue
			}
			begins := later(start, r.Start)
			if r.State == Deprecated && !r.BlockAt.IsZero() {
				begins = later(begins, r.BlockAt)
			}
			if !intersects(begins, w.End) {
				continue
			}
			seen := false
			for _, profile := range w.Profiles {
				if !subjectTarget(r, w, profile) {
					continue
				}
				seen = true
				if r.State == Prohibit && !begins.After(start) &&
					(r.End.IsZero() || !w.End.IsZero() && !r.End.Before(w.End)) &&
					(r.Generation == "" || r.Generation == w.Generation) {
					blocked[profile] = true
				}
			}
			if seen {
				code := "PROFILE_RESTRICTION"
				if r.State == Prohibit {
					code = "PROFILE_PROHIBITED"
				}
				emit(code, r.ID, begins)
			}
		}
		if len(blocked) == len(w.Profiles) {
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
			if !w.Allow || !relevantRule(restriction, group, w, s.At) {
				continue
			}
			for _, profile := range w.Profiles {
				if !subjectTarget(restriction, w, profile) {
					for _, role := range restriction.Roles {
						if role != SubjectKey && role != ReplacementKey {
							s.Indeterminate = true
						}
					}
					continue
				}
				start := later(s.At, later(w.Start, restriction.Start))
				end := earlier(w.End, restriction.End)
				if restriction.State == Prohibit {
					continue
				}
				if restriction.State == Restrict || restriction.State == Deprecated && !restriction.BlockAt.IsZero() {
					end = earlier(end, restriction.BlockAt)
					if restriction.State == Restrict {
						end = start
					}
					for _, g := range rules.Exceptions {
						if g.RestrictionID == restriction.ID && g.Operation == w.Operation &&
							(g.Profile == (Algorithm{}) || g.Profile == profile) && (g.Group == "" || g.Group == group) {
							end = later(end, earlier(g.End, earlier(w.End, restriction.End)))
						}
					}
				}
				if !intersects(start, end) {
					continue
				}
				bound := w.Deadline
				if w.MaxSeconds > 0 && !end.IsZero() && w.MaxSeconds <= 253402300799-end.Unix() {
					bound = earlier(bound, time.Unix(end.Unix()+w.MaxSeconds, 0).UTC())
				}
				if bound.IsZero() {
					s.Indeterminate = true
				} else if bound.After(start) {
					s.FutureUntil = later(s.FutureUntil, bound.UTC())
				}
			}
		}
	}
}
