// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"slices"
	"time"
)

// A zero end is open. These intervals describe when an operation could
// take place, independently of how long its certificate could last.
type subjectInterval struct {
	start, end time.Time
}

func firstGap(at, end time.Time, blocked []subjectInterval) (time.Time, bool) {
	slices.SortFunc(blocked, func(a, b subjectInterval) int { return a.start.Compare(b.start) })
	for _, b := range blocked {
		if b.start.After(at) {
			break
		}
		if b.end.IsZero() {
			return time.Time{}, false
		}
		at = later(at, b.end)
	}
	return at, intersects(at, end)
}

// blockedSubjectIntervals subtracts applicable grants from one restriction.
// A grant cannot release any other restriction. The audit considers the
// possibility of an eligible holder. General advice assumes no personal grant.
func (rules PopulationRules) blockedSubjectIntervals(blocked []subjectInterval, w Window, profile Algorithm, r Restriction, span subjectInterval, audit bool) []subjectInterval {
	if !audit || !r.AllowException || r.State == Prohibit {
		return append(blocked, span)
	}
	var grants []subjectInterval
	for _, e := range rules.Exceptions {
		if e.RestrictionID != r.ID || e.Operation != w.Operation || e.Group != "" && e.Group != rules.Policy.Group ||
			e.Generation != "" && w.Generation != PredecessorGeneration && e.Generation != w.Generation ||
			e.Profile != (Algorithm{}) && e.Profile != profile {
			continue
		}
		start := later(span.start, e.Start)
		end := earlier(span.end, earlier(e.End, e.Deadline))
		if intersects(start, end) {
			grants = append(grants, subjectInterval{start: start, end: end})
		}
	}
	slices.SortFunc(grants, func(a, b subjectInterval) int { return a.start.Compare(b.start) })
	for _, g := range grants {
		if g.start.After(span.start) {
			blocked = append(blocked, subjectInterval{start: span.start, end: g.start})
		}
		span.start = later(span.start, g.end)
	}
	if intersects(span.start, span.end) {
		blocked = append(blocked, span)
	}
	return blocked
}

// firstSubjectTime computes the first gap in the union of subject bans.
// The caller resolves a predecessor generation when one is known.
// This is a calendar diagnostic and cannot grant an operation.
func (rules PopulationRules) firstSubjectTime(w Window, profile Algorithm, at time.Time, audit bool) (time.Time, bool) {
	start, end := later(w.Start, at), earlier(w.End, w.Deadline)
	if !w.Allow || !intersects(start, end) {
		return time.Time{}, false
	}
	var blocked []subjectInterval
	for _, r := range rules.Restrictions {
		if r.State != Restrict && r.State != Prohibit && !(r.State == Deprecated && !r.BlockAt.IsZero()) {
			continue
		}
		if !relevantRule(r, rules.Policy.Group, w, at) || !subjectTarget(r, w, profile) ||
			r.Generation != "" && w.Generation == PredecessorGeneration {
			continue
		}
		span := subjectInterval{start: later(start, later(r.Start, r.BlockAt)), end: earlier(end, r.End)}
		if intersects(span.start, span.end) {
			blocked = rules.blockedSubjectIntervals(blocked, w, profile, r, span, audit)
		}
	}
	return firstGap(start, end, blocked)
}
