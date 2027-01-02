// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"slices"
	"time"

	"github.com/google/uuid"
)

func activeWindow(p *PopulationPolicy, op Operation, at time.Time) *Window {
	for i := range p.Windows {
		w := &p.Windows[i]
		if w.Operation == op && inInterval(at, w.Start, w.End) {
			return w
		}
	}
	return nil
}

func generationFor(w *Window, previous [16]byte) ([16]byte, string) {
	if w == nil {
		return [16]byte{}, "NO_ACTIVE_WINDOW"
	}
	if !w.Allow {
		return [16]byte{}, "OPERATION_DENIED"
	}
	if w.Generation == PredecessorGeneration {
		if previous == ([16]byte{}) {
			return [16]byte{}, "PREDECESSOR_REQUIRED"
		}
		return previous, ""
	}
	id, err := uuid.Parse(w.Generation)
	if err != nil || id == uuid.Nil {
		return [16]byte{}, "ISSUER_UNAVAILABLE"
	}
	return id, ""
}

// PopulationGeneration resolves a candidate for routing. A nil policy
// preserves ordinary issuer selection (zero UUID, no error). This result
// is not authorization. Recheck with EvaluateWithPopulation at commitment.
func PopulationGeneration(p *PopulationPolicy, op Operation, at time.Time, previous [16]byte) ([16]byte, string) {
	if !leafOperation(op) || !validTime(at) {
		return [16]byte{}, "OPERATION_DENIED"
	}
	if p == nil {
		return [16]byte{}, ""
	}
	if ValidatePopulationPolicy(*p) != nil {
		return [16]byte{}, "INVALID_POLICY"
	}
	return generationFor(activeWindow(p, op, at), previous)
}

func (d PopulationDecision) denied(reason string) PopulationDecision {
	d.Reason = reason
	// No grant was used if a subsequent check refused the operation.
	d.Exceptions = nil
	return d
}

func (d *PopulationDecision) observe(times ...time.Time) {
	for _, t := range times {
		if t.After(d.At) && (d.NextChange.IsZero() || t.Before(d.NextChange)) {
			d.NextChange = t.UTC()
		}
	}
}

func (d *PopulationDecision) ceiling(bound time.Time, name string) {
	if !bound.IsZero() && bound.Before(d.NotAfter) {
		d.NotAfter = bound.UTC()
		d.LimitingBound = name
	}
}

func (d *PopulationDecision) limits(deadline time.Time, seconds int64, label string) {
	d.ceiling(deadline, label+"_deadline")
	// Both operands are bounded by GeneralizedTime; do not convert the
	// duration to nanoseconds, or extend a shorter existing validity.
	if seconds > 0 && seconds < d.NotAfter.Unix()-d.NotBefore.Unix() {
		d.ceiling(time.Unix(d.NotBefore.Unix()+seconds, 0), label+"_duration")
	}
}

func (d *PopulationDecision) record(e Exemption) {
	d.Exceptions = append(d.Exceptions, RuleReference{ID: e.ID, Version: e.Version})
	d.limits(e.Deadline, e.MaxSeconds, "exception")
}

func (e Exemption) applicable(f PopulationFacts) bool {
	return e.Operation == f.Operation && (e.Group == "" || e.Group == f.Group) &&
		(e.PredecessorSHA256 == "" || e.PredecessorSHA256 == f.PredecessorSHA256) &&
		(e.Generation == "" || e.Generation == uuid.UUID(f.Generation).String()) &&
		(e.Profile == (Algorithm{}) || e.Profile == f.Subject)
}

type exemptions struct {
	windows      map[string]Exemption
	restrictions map[string]Exemption
}

func (d *PopulationDecision) exemptions(f PopulationFacts, grants []Exemption) exemptions {
	current := exemptions{windows: make(map[string]Exemption), restrictions: make(map[string]Exemption)}
	for _, e := range grants {
		if !e.applicable(f) {
			continue
		}
		d.observe(e.Start, e.End)
		if !inInterval(d.At, e.Start, e.End) {
			continue
		}
		if e.WindowID != "" {
			current.windows[e.WindowID] = e
		} else {
			current.restrictions[e.RestrictionID] = e
		}
	}
	return current
}

func (d *PopulationDecision) restrictions(f PopulationFacts, restrictions []Restriction, uses []CryptoUse, grants exemptions) string {
	reason := ""
	for _, r := range restrictions {
		match, known := r.matchUses(f, uses)
		if !match && known {
			continue
		}
		d.observe(r.Start, r.End, r.BlockAt)
		if !inInterval(d.At, r.Start, r.End) || r.State == Unrestricted {
			continue
		}
		if !match {
			if reason != "ALGORITHM_PROHIBITED" {
				reason = "CRYPTO_FACTS_REQUIRED"
			}
			continue
		}
		d.Restrictions = append(d.Restrictions, RuleReference{ID: r.ID, Version: r.Version})
		switch r.State {
		case Prohibit:
			reason = "ALGORITHM_PROHIBITED"
		case Watch:
			d.ReviewDue = true
		case Deprecated:
			d.ReviewDue = true
			if r.BlockAt.IsZero() || d.At.Before(r.BlockAt) {
				continue
			}
			fallthrough
		case Restrict:
			if e, ok := grants.restrictions[r.ID]; ok {
				d.record(e)
			} else if reason == "" {
				reason = "ALGORITHM_RESTRICTED"
			}
		}
	}
	return reason
}

// nextRekey considers the first eligible instant for each profile. A
// general recommendation never depends on a holder-specific exemption.
func (d *PopulationDecision) nextRekey(f PopulationFacts, rules PopulationRules) {
	var first time.Time
	for _, w := range rules.Policy.Windows {
		if w.Operation != Rekey || !w.Allow {
			continue
		}
		target, reason := generationFor(&w, f.PreviousGeneration)
		if reason != "" {
			continue
		}
		w.Generation = uuid.UUID(target).String()
		for _, profile := range w.Profiles {
			at, ok := rules.firstSubjectTime(w, profile, f.Now, false)
			if !ok || !first.IsZero() && at.After(first) {
				continue
			}
			if !rules.rekeyCandidate(f, target, profile, at) {
				continue
			}
			if first.IsZero() || at.Before(first) {
				first = at
				d.RekeyStart = w.Start.UTC()
				if at.After(f.Now) {
					d.RekeyStart = at.UTC()
				}
				d.RekeyProfiles = nil
			}
			d.RekeyProfiles = append(d.RekeyProfiles, profile)
		}
	}
}

// Routing may run before the issuer and path are known. Do not use
// evidence about the renewal issuer for a different replacement issuer.
func (rules PopulationRules) rekeyCandidate(f PopulationFacts, target [16]byte, profile Algorithm, at time.Time) bool {
	if target != f.Generation {
		for _, r := range rules.Restrictions {
			if r.Group != "" && r.Group != f.Group || !slices.Contains(r.Operations, Rekey) ||
				!inInterval(at, r.Start, r.End) || r.State == Unrestricted {
				continue
			}
			for _, role := range r.Roles {
				if role != SubjectKey && role != ReplacementKey {
					return false
				}
			}
		}
		f.Uses = nil
	}
	f.Operation = Rekey
	f.Now = at
	f.Subject = profile
	f.Generation = target
	uses, ok := f.uses()
	if !ok {
		return false
	}
	probe := PopulationDecision{At: at}
	return probe.restrictions(f, rules.Restrictions, uses, exemptions{}) == ""
}

func (d *PopulationDecision) window(f PopulationFacts, p *PopulationPolicy, grants exemptions) string {
	if p == nil || !leafOperation(f.Operation) {
		return ""
	}
	for _, w := range p.Windows {
		if w.Operation == d.Operation {
			d.observe(w.Start, w.End)
		}
	}
	w := activeWindow(p, d.Operation, d.At)
	if w != nil {
		d.WindowID = w.ID
		d.Profiles = slices.Clone(w.Profiles)
	}
	target, reason := generationFor(w, f.PreviousGeneration)
	if reason != "" {
		return reason
	}
	if target != d.Generation {
		return "ISSUER_UNAVAILABLE"
	}
	if !slices.Contains(w.Profiles, d.Subject) {
		if e, ok := grants.windows[w.ID]; ok {
			d.record(e)
		} else if d.Operation == Renew {

			return "REKEY_REQUIRED"
		} else {
			return "SUBJECT_ALGORITHM_DENIED"
		}
	}
	d.limits(w.Deadline, w.MaxSeconds, "window")
	return ""
}

// EvaluatePopulation evaluates only population constraints on the proposed
// facts. It is pure, reads no clock or store and grants no base rights. A
// simulation must identify any missing facts. Validity inputs are rendered
// X.509 times, already rounded down to whole seconds by the trusted adapter.
func EvaluatePopulation(f PopulationFacts, rules PopulationRules) PopulationDecision {
	d := PopulationDecision{
		Operation: f.Operation, Group: f.Group, At: f.Now.UTC(),
		Generation: f.Generation, Signer: f.Signer, Subject: f.Subject,
		NotBefore: f.NotBefore.UTC(), NotAfter: f.NotAfter.UTC(),
	}
	if !identifier(f.Group) || !validTime(f.Now) || f.Generation == ([16]byte{}) ||
		!f.Signer.signing() || !leafOperation(f.Operation) && f.Operation != PublishCRL ||
		f.PredecessorSHA256 != "" && !exactFingerprint(f.PredecessorSHA256) {
		return d.denied("INVALID_FACTS")
	}
	if rules.Policy != nil {
		if rules.Policy.Group != f.Group {
			return d.denied("GROUP_UNKNOWN")
		}
		d.PolicyVersion = rules.Policy.Version
	}
	if ValidatePopulationRules(rules) != nil {
		return d.denied("INVALID_POLICY")
	}
	if leafOperation(f.Operation) {
		if !validKeyAlgorithm(f.Subject) {
			return d.denied("SUBJECT_ALGORITHM_DENIED")
		}
		if (f.Operation == Renew || f.Operation == Rekey) && f.PreviousGeneration == ([16]byte{}) {
			return d.denied("PREDECESSOR_REQUIRED")
		}
		if !wholeSecond(f.NotBefore) || !wholeSecond(f.NotAfter) {
			return d.denied("INVALID_VALIDITY")
		}
		d.LimitingBound = "request_or_authority"
	} else if f.Subject != (Algorithm{}) || !f.NotBefore.IsZero() || !f.NotAfter.IsZero() {
		return d.denied("INVALID_FACTS")
	}
	uses, ok := f.uses()
	if !ok {
		return d.denied("INVALID_FACTS")
	}
	grants := d.exemptions(f, rules.Exceptions)
	if reason := d.restrictions(f, rules.Restrictions, uses, grants); reason != "" {
		if f.Operation == Renew && rules.Policy != nil {
			d.nextRekey(f, rules)
		}
		return d.denied(reason)
	}
	if reason := d.window(f, rules.Policy, grants); reason != "" {
		if f.Operation == Renew && rules.Policy != nil {
			d.nextRekey(f, rules)
		}
		return d.denied(reason)
	}
	if leafOperation(f.Operation) && (!d.NotAfter.After(d.NotBefore) || !d.NotAfter.After(d.At)) {
		return d.denied("VALIDITY_EXHAUSTED")
	}
	return d
}

// EvaluateWithPopulation binds the pure evaluator to the existing policy,
// authenticated predecessor and signer. The trusted caller must verify the
// group and fingerprint against the exact request, receipt and revision,
// and must repeat this check on ordered facts before signature.
func EvaluateWithPopulation(req Request, row Policy, f PopulationFacts, rules PopulationRules) PopulationDecision {
	if !req.Authorized || req.Scope != row.Scope || req.Scope.Generation != f.Generation ||
		req.Scope.Subject.Algorithm != f.Subject || req.Scope.Signer != f.Signer ||
		!req.Now.Equal(f.Now) || req.Previous == nil && (f.PreviousGeneration != ([16]byte{}) || f.PredecessorSHA256 != "") ||
		req.Previous != nil && req.Previous.Generation != f.PreviousGeneration {
		return PopulationDecision{Reason: "scope_denied"}
	}
	d := EvaluatePopulation(f, rules)
	grant := evaluate(req, row, d)
	if !grant.Allowed() {
		if grant.Reason == "explicit_issue_required" && !d.Allowed() && d.PolicyVersion != 0 {
			return d
		}
		return PopulationDecision{Reason: grant.Reason}
	}
	if grant.Operation != f.Operation {
		return PopulationDecision{Reason: "operation_denied"}
	}
	d.ReviewDue = d.ReviewDue || grant.ReviewDue
	return d
}

// EvaluateRekeyReturn checks the same rekey in both groups. The caller
// resolves an active destination within the same CA and verifies the
// lineage. A zero second decision denotes no movement. On any failure the
// first decision denies signing. Base authorization remains mandatory.
func EvaluateRekeyReturn(f PopulationFacts, current, destination PopulationRules, origin string) (PopulationDecision, PopulationDecision) {
	d := EvaluatePopulation(f, current)
	if !d.Allowed() || f.Operation != Rekey || current.Policy == nil ||
		!current.Policy.ReturnToOriginOnCompliantRekey || f.Group == origin {
		return d, PopulationDecision{}
	}
	if !identifier(origin) || len(d.Exceptions) != 0 {
		return d.denied("RETURN_TARGET_DENIED"), PopulationDecision{}
	}
	f.Group = origin
	target := EvaluatePopulation(f, destination)
	if !target.Allowed() || len(target.Exceptions) != 0 {
		return d.denied("RETURN_TARGET_DENIED"), target.denied("RETURN_TARGET_DENIED")
	}
	d.ceiling(target.NotAfter, "return_target")
	target.ceiling(d.NotAfter, "remediation")
	d.observe(target.NextChange)
	return d, target
}

// PopulationWindow describes the routing decision, without validating the
// subject, path, exceptions or proof. It cannot authorize a signature.
// RekeyProfiles here are configured candidates only. EvaluatePopulation
// additionally checks restrictions on the actual facts.
func PopulationWindow(p *PopulationPolicy, op Operation, at time.Time, previous [16]byte) PopulationDecision {
	return (PopulationRules{Policy: p}).RoutingWindow(op, at, previous)
}

// RoutingWindow resolves the same routing decision with the approved
// restrictions. Its rekey suggestions grant no base rights.
func (rules PopulationRules) RoutingWindow(op Operation, at time.Time, previous [16]byte) PopulationDecision {
	p := rules.Policy
	gen, reason := PopulationGeneration(p, op, at, previous)
	d := PopulationDecision{Operation: op, At: at.UTC(), Generation: gen, Reason: reason}
	if p == nil || reason == "INVALID_POLICY" || !leafOperation(op) || !validTime(at) {
		return d
	}
	d.Group = p.Group
	d.PolicyVersion = p.Version

	for i := range p.Windows {
		w := &p.Windows[i]
		if w.Operation == op {
			d.observe(w.Start, w.End)
			if inInterval(at, w.Start, w.End) {
				d.WindowID = w.ID
				d.Profiles = slices.Clone(w.Profiles)
			}
		}
	}
	if op == Renew {
		if ValidatePopulationRules(rules) != nil {
			return d.denied("INVALID_POLICY")
		}
		d.nextRekey(PopulationFacts{Group: p.Group, Now: at, PreviousGeneration: previous}, rules)
	}
	return d
}
