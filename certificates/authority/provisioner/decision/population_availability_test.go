// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"slices"
	"testing"
	"time"
)

func TestPopulationResidualExposure(t *testing.T) {
	f := exampleFacts()
	f.NotAfter = f.Now.AddDate(1, 0, 0)
	rules := exampleRules(f)
	w := &rules.Policy.Windows[0]
	w.MaxSeconds = 90 * 86400
	r := exampleRestriction(f)
	r.State = Prohibit
	r.AllowException = false
	r.Start = f.Now.Add(24 * time.Hour)
	rules.Restrictions = []Restriction{r}
	actual := EvaluatePopulation(f, rules)
	if !actual.Allowed() || !actual.NotAfter.After(r.Start) {
		t.Fatal(actual)
	}
	report := NewExposureReport(f.Now)
	if err := report.ObserveGroup(f.Group, rules); err != nil {
		t.Fatal(err)
	}
	got := report.Result(true)
	want := r.Start.Add(90 * 24 * time.Hour)
	if got.Indeterminate || !got.FutureUntil.Equal(want) {
		t.Fatalf("issuance at %v permits expiry %v, restriction from %v, projection %v indeterminate=%v, want upper bound %v", f.Now, actual.NotAfter, r.Start, got.FutureUntil, got.Indeterminate, want)
	}
}

func TestPopulationAuditBlockedRekey(t *testing.T) {
	f := exampleFacts()
	f.Operation = Rekey
	f.PreviousGeneration = f.Generation
	rules := exampleRules(f)
	r := exampleRestriction(f)
	r.AllowException = false
	rules.Restrictions = []Restriction{r}
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_RESTRICTED")
	audit := AuditPopulation(rules, f.Now, nil)
	for _, code := range []string{"NO_ALLOWED_PROFILE", "NO_SUCCESSOR_WINDOW"} {
		if !slices.ContainsFunc(audit, func(x PolicyFinding) bool { return x.Code == code && x.Operation == Rekey }) {
			t.Errorf("missing %s for rekey: %+v", code, audit)
		}
	}
}

func TestPopulationExposureCutovers(t *testing.T) {
	f := exampleFacts()
	hour := time.Hour
	cut := f.Now.Add(24 * hour)
	zero := time.Time{}
	for _, tc := range []struct {
		name                 string
		state                RestrictionState
		start, end, deadline time.Time
		seconds              int64
		want                 time.Time
		unknown              bool
	}{
		{"past-window", Prohibit, cut, f.Now, zero, 86400, zero, false},
		{"earlier-window", Prohibit, cut, cut.Add(-hour), zero, 86400, cut.Add(23 * hour), false},
		{"expires-before-cutover", Prohibit, cut, zero, cut.Add(-hour), 0, zero, false},
		{"deadline", Restrict, cut, zero, cut.Add(hour), 86400, cut.Add(hour), false},
		{"open-validity", Prohibit, cut, zero, zero, 0, zero, true},
		{"already-prohibited", Prohibit, f.Now, zero, zero, 0, zero, false},
		{"restricted", Restrict, cut, zero, zero, 86400, cut.Add(24 * hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := exampleRules(f)
			w := &rules.Policy.Windows[0]
			w.MaxSeconds = tc.seconds
			w.End = tc.end
			w.Deadline = tc.deadline
			r := exampleRestriction(f)
			r.State = tc.state
			r.Start = tc.start
			r.AllowException = false
			rules.Restrictions = []Restriction{r}
			report := NewExposureReport(f.Now)
			if err := report.ObserveGroup(f.Group, rules); err != nil {
				t.Fatal(err)
			}
			got := report.Result(true)
			if !got.FutureUntil.Equal(tc.want) || got.Indeterminate != tc.unknown {
				t.Fatalf("projection %v indeterminate=%v", got.FutureUntil, got.Indeterminate)
			}
		})
	}
}

func TestPopulationRekeyIntervals(t *testing.T) {
	f := exampleFacts()
	f.Operation = Rekey
	f.PreviousGeneration = f.Generation
	split := f.Now.Add(time.Hour)
	end := split.Add(time.Hour)
	first := exampleRestriction(f)
	first.Roles = []CryptoRole{ReplacementKey}
	first.End = split
	second := first
	second.ID = "later"
	second.Start = split
	second.End = end
	gap := second
	gap.Start = split.Add(time.Second)
	deprecated := first
	deprecated.ID = "deprecated"
	deprecated.State = Deprecated
	deprecated.BlockAt = f.Now
	deprecated.End = end
	grant := exampleExemption(f)
	grant.Start = f.Now.Add(time.Second)
	grant.End = split
	wrong := grant
	wrong.Profile = Algorithm{Name: "ML-DSA-65"}
	for _, tc := range []struct {
		name         string
		restrictions []Restriction
		grants       []Exemption
		deadline     time.Time
		blocked      bool
		advice       time.Time
	}{
		{"touching", []Restriction{second, first}, nil, time.Time{}, true, time.Time{}},
		{"one-second-gap", []Restriction{first, gap}, nil, time.Time{}, false, split},
		{"deadline-at-reopening", []Restriction{first}, nil, split, true, time.Time{}},
		{"deprecated-at-cutover", []Restriction{deprecated}, nil, time.Time{}, true, time.Time{}},
		{"exemption", []Restriction{first, second}, []Exemption{grant}, time.Time{}, false, time.Time{}},
		{"wrong-profile", []Restriction{first, second}, []Exemption{wrong}, time.Time{}, true, time.Time{}},
		{"one-grant-cannot-release-two-rules", []Restriction{first, deprecated}, []Exemption{grant}, time.Time{}, true, time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := exampleRules(f)
			w := &rules.Policy.Windows[0]
			w.End = end
			w.Deadline = tc.deadline
			w.Generation = PredecessorGeneration
			rules.Restrictions = tc.restrictions
			rules.Exceptions = tc.grants
			if err := ValidatePopulationRules(rules); err != nil {
				t.Fatal(err)
			}
			audit := AuditPopulation(rules, f.Now, nil)
			for _, code := range []string{"NO_ALLOWED_PROFILE", "NO_SUCCESSOR_WINDOW"} {
				if slices.ContainsFunc(audit, func(x PolicyFinding) bool { return x.Operation == Rekey && x.Code == code }) != tc.blocked {
					t.Fatalf("unexpected %s state in %+v", code, audit)
				}
			}
			renewal := f
			renewal.Operation = Renew
			for _, d := range []PopulationDecision{
				rules.RoutingWindow(Renew, f.Now, f.PreviousGeneration), EvaluatePopulation(renewal, rules),
			} {
				assertReason(t, d, "NO_ACTIVE_WINDOW")
				if !d.RekeyStart.Equal(tc.advice) || tc.advice.IsZero() && len(d.RekeyProfiles) > 0 || !tc.advice.IsZero() && !slices.Equal(d.RekeyProfiles, w.Profiles) {
					t.Fatalf("unexpected rekey advice %+v", d)
				}
			}
			if !tc.advice.IsZero() {
				candidate := f
				candidate.Now = tc.advice
				assertReason(t, EvaluatePopulation(candidate, rules), "")
			}
		})
	}
}
