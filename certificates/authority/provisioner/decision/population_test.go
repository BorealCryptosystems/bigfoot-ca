// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/x509"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func exampleFacts() PopulationFacts {
	r, _ := validRequest()
	return PopulationFacts{
		Group: "applications", Operation: Issue,
		Now: r.Now, NotBefore: r.Now.Add(-time.Minute),
		NotAfter: r.Now.AddDate(1, 0, 0), Generation: r.Scope.Generation,
		Subject: r.Scope.Subject.Algorithm, Signer: r.Scope.Signer,
	}
}

func exampleRules(f PopulationFacts) PopulationRules {
	return PopulationRules{Policy: &PopulationPolicy{
		Group: f.Group, Version: 3,
		Windows: []Window{{
			ID: "normal", Operation: f.Operation, Allow: true,
			Generation: uuid.UUID(f.Generation).String(),
			Profiles:   []Algorithm{f.Subject},
		}},
	}}
}

func assertReason(t *testing.T, d PopulationDecision, expected string) {
	t.Helper()
	if d.Reason != expected || d.Allowed() != (expected == "") {
		t.Fatalf("want %q, got %+v", expected, d)
	}
}

func TestPopulationPolicyActivation(t *testing.T) {
	f := exampleFacts()
	rules := exampleRules(f)
	assertReason(t, EvaluatePopulation(f, PopulationRules{}), "")
	assertReason(t, EvaluatePopulation(f, rules), "")
	rules.Policy.Windows = nil
	assertReason(t, EvaluatePopulation(f, rules), "NO_ACTIVE_WINDOW")
	rules.Policy.Group = "different"
	assertReason(t, EvaluatePopulation(f, rules), "GROUP_UNKNOWN")
	f.NotBefore = time.Time{}
	assertReason(t, EvaluatePopulation(f, PopulationRules{}), "INVALID_VALIDITY")
	if (PopulationDecision{}).Allowed() {
		t.Fatal("empty decision granted")
	}
}

func TestPopulationCalendarBoundaries(t *testing.T) {
	f := exampleFacts()
	p := exampleRules(f)
	first := p.Policy.Windows[0]
	first.End = f.Now.In(time.FixedZone("plus0530", 19800))
	second := first
	second.ID = "after"
	second.Start = f.Now
	second.End = f.Now.Add(time.Hour)
	second.Generation = uuid.UUID{2}.String()
	second.Profiles = []Algorithm{{Name: "ML-DSA-65"}}
	p.Policy.Windows = []Window{second, first}
	for _, tc := range []struct {
		offset time.Duration
		target byte
		want   string
	}{
		{-1, 1, ""}, {0, 2, ""}, {1, 2, ""}, {time.Hour - 1, 2, ""},
		{time.Hour, 0, "NO_ACTIVE_WINDOW"}, {time.Hour + 1, 0, "NO_ACTIVE_WINDOW"},
	} {
		facts := f
		facts.Now = f.Now.Add(tc.offset)
		target, reason := PopulationGeneration(p.Policy, Issue, facts.Now, [16]byte{})
		if reason != tc.want || target != ([16]byte{tc.target}) && tc.target != 0 {
			t.Fatalf("at %v, target %x, reason %s", tc.offset, target, reason)
		}
		if tc.target == 2 {
			assertReason(t, EvaluatePopulation(facts, p), "ISSUER_UNAVAILABLE")
			facts.Generation = target
			facts.Subject = second.Profiles[0]
		}
		d := EvaluatePopulation(facts, p)
		assertReason(t, d, tc.want)
		if tc.target == 1 && !d.NextChange.Equal(f.Now) || tc.target == 2 && !d.NextChange.Equal(second.End) {
			t.Fatalf("next transition %v", d.NextChange)
		}
	}
	p.Policy.Windows[0].Start = f.Now.Add(time.Second)
	assertReason(t, EvaluatePopulation(f, p), "NO_ACTIVE_WINDOW")
	if p.Policy.Windows[0].ID != "after" {
		t.Fatal("input order changed")
	}
}

func TestPopulationInvalidCalendars(t *testing.T) {
	f := exampleFacts()
	for name, edit := range map[string]func(*Window){
		"inverted":              func(w *Window) { w.Start = f.Now; w.End = f.Now.Add(-time.Hour) },
		"zero":                  func(w *Window) { w.Start = f.Now; w.End = w.Start },
		"subsecond":             func(w *Window) { w.End = f.Now.Add(time.Nanosecond) },
		"no validity":           func(w *Window) { w.Start = f.Now; w.Deadline = f.Now },
		"no key":                func(w *Window) { w.Profiles = nil },
		"duplicate":             func(w *Window) { w.Profiles = append(w.Profiles, f.Subject) },
		"bad curve":             func(w *Window) { w.Profiles[0].Curve = "P-123" },
		"unknown operation":     func(w *Window) { w.Operation = "unknown" },
		"incompatible selector": func(w *Window) { w.Generation = PredecessorGeneration },
		"zero issuer":           func(w *Window) { w.Generation = uuid.Nil.String() },
		"negative":              func(w *Window) { w.MaxSeconds = -1 },
		"overflow":              func(w *Window) { w.MaxSeconds = math.MaxInt64 },
		"denial with grant":     func(w *Window) { w.Allow = false },
	} {
		t.Run(name, func(t *testing.T) {
			p := exampleRules(f)
			edit(&p.Policy.Windows[0])
			assertReason(t, EvaluatePopulation(f, p), "INVALID_POLICY")
		})
	}
	p := exampleRules(f)
	w := p.Policy.Windows[0]
	w.ID = "second"
	w.Start = f.Now.Add(time.Hour)
	p.Policy.Windows = append(p.Policy.Windows, w)
	assertReason(t, EvaluatePopulation(f, p), "INVALID_POLICY")
	w.Operation = Rekey
	p.Policy.Windows[1] = w
	assertReason(t, EvaluatePopulation(f, p), "")
}

func TestPopulationValidity(t *testing.T) {
	f := exampleFacts()
	wanted := f.NotBefore.Add(24 * time.Hour)
	for _, tc := range []struct {
		name                        string
		days                        int64
		request, deadline, expected time.Time
		bound                       string
	}{
		{"request", 2, wanted, f.NotAfter, wanted, "request_or_authority"},
		{"duration", 1, f.NotAfter, f.NotAfter, wanted, "window_duration"},
		{"absolute", 2, f.NotAfter, wanted, wanted, "window_deadline"},
		{"tie", 1, wanted, wanted, wanted, "request_or_authority"},
		{"only deadline", 0, f.NotAfter, wanted, wanted, "window_deadline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, op := range []Operation{Issue, Renew, Rekey} {
				c := f
				c.Operation = op
				if op != Issue {
					c.PreviousGeneration = c.Generation
				}
				c.NotAfter = tc.request
				rules := exampleRules(c)
				w := &rules.Policy.Windows[0]
				w.End = c.Now.Add(time.Minute)
				w.MaxSeconds = tc.days * 86400
				w.Deadline = tc.deadline
				d := EvaluatePopulation(c, rules)
				assertReason(t, d, "")
				if !d.NotAfter.Equal(tc.expected) || d.LimitingBound != tc.bound || !d.NotAfter.After(w.End) {
					t.Fatal(d)
				}
			}
		})
	}
	rules := exampleRules(f)
	w := &rules.Policy.Windows[0]
	w.MaxSeconds = 60
	assertReason(t, EvaluatePopulation(f, rules), "VALIDITY_EXHAUSTED")
	w.MaxSeconds = 0
	w.Deadline = f.Now.Add(time.Minute)
	w.End = f.Now.Add(time.Hour)
	d := EvaluatePopulation(f, rules)
	if !d.NotAfter.Equal(w.Deadline) || !d.Allowed() {
		t.Fatal(d)
	}
	w.Deadline = time.Time{}
	f.NotAfter = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	w.MaxSeconds = 315537897599
	d = EvaluatePopulation(f, rules)
	if !d.NotAfter.Equal(f.NotAfter) || !d.Allowed() {
		t.Fatal(d)
	}
}

func TestPopulationTransitionCalendar(t *testing.T) {
	utc := func(year int, month time.Month, day int) time.Time {
		return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	}
	r, p := validRequest()
	r.Now = utc(2028, 12, 20)
	r.Proof = Holder
	r.Intent = Renew
	r.Previous = previous(r, SameKey)
	r.Previous.NotAfter = utc(2029, 2, 1)
	r.Scope.Generation = [16]byte{2}
	ml := Algorithm{Name: "ML-DSA-65"}
	r.Scope.Signer = ml
	p.Scope = r.Scope
	f := exampleFacts()
	f.Now = r.Now
	f.NotBefore = r.Now
	f.NotAfter = r.Now.AddDate(0, 0, 60)
	f.Operation = Renew
	f.Signer = ml
	f.Generation = r.Scope.Generation
	f.PreviousGeneration = r.Previous.Generation
	g2 := uuid.UUID(f.Generation).String()
	p256 := []Algorithm{f.Subject}
	pq := []Algorithm{ml}
	boundary := utc(2029, 1, 1)
	change := utc(2028, 7, 1)
	const day = 86400
	rules := PopulationRules{Policy: &PopulationPolicy{Group: f.Group, Version: 1, Windows: []Window{
		{ID: "issue", Operation: Issue, Start: utc(2028, 1, 1), Allow: true, Generation: g2, Profiles: pq, MaxSeconds: 365 * day},
		{ID: "original", Operation: Renew, End: change, Allow: true, Generation: PredecessorGeneration, Profiles: p256, MaxSeconds: 90 * day, Deadline: utc(2028, 9, 30)},
		{ID: "transition", Operation: Renew, Start: change, End: boundary, Allow: true, Generation: g2, Profiles: p256, MaxSeconds: 60 * day, Deadline: utc(2029, 1, 31)},
		{ID: "stop", Operation: Renew, Start: boundary},
		{ID: "replace", Operation: Rekey, Start: change, End: boundary, Allow: true, Generation: g2, Profiles: pq, MaxSeconds: 180 * day},
		{ID: "after", Operation: Rekey, Start: boundary, Allow: true, Generation: g2, Profiles: pq, MaxSeconds: 365 * day},
	}}}
	if got := Evaluate(r, p); got.Reason != "explicit_issue_required" {
		t.Fatal(got)
	}
	d := EvaluateWithPopulation(r, p, f, rules)
	assertReason(t, d, "")
	if d.WindowID != "transition" || !d.NotAfter.Equal(utc(2029, 1, 31)) {
		t.Fatal(d)
	}
	assertReason(t, EvaluateWithPopulation(r, p, f, PopulationRules{}), "explicit_issue_required")
	r.Now = boundary
	assertReason(t, EvaluateWithPopulation(r, p, f, rules), "scope_denied")
	f.Now = boundary
	f.NotBefore = boundary
	assertReason(t, EvaluateWithPopulation(r, p, f, rules), "OPERATION_DENIED")
	r.Intent = Rekey
	r.Proof = HolderAndNewKey
	r.Scope.Subject.Algorithm = ml
	r.Previous.Relation = NewKey
	p.Scope = r.Scope
	f.Operation = Rekey
	f.Subject = ml
	assertReason(t, EvaluateWithPopulation(r, p, f, rules), "")
	for name, edit := range map[string]func(*Request){
		"reused":      func(r *Request) { r.Previous.Relation = SameKey },
		"partial":     func(r *Request) { r.Previous.Relation = SharedComponent },
		"status":      func(r *Request) { r.Previous.Status = Revoked },
		"compromised": func(r *Request) { r.Previous.Key = Blocked },
		"proof":       func(r *Request) { r.Proof = Holder },
		"usage":       func(r *Request) { r.Scope.Subject.Usage |= x509.KeyUsageContentCommitment },
		"eku":         func(r *Request) { r.Scope.Subject.Extended = 2 },
		"late":        func(r *Request) { r.Previous.NotAfter = change },
	} {
		t.Run(name, func(t *testing.T) {
			req, row, old := r, p, *r.Previous
			req.Previous = &old
			edit(&req)
			row.Scope = req.Scope
			if d := EvaluateWithPopulation(req, row, f, rules); d.Allowed() {
				t.Fatal(d)
			}
		})
	}
	p.Global.Rekey = Deny
	assertReason(t, EvaluateWithPopulation(r, p, f, rules), "operation_denied")
	asOrder(&r, &p)
	r.Previous.Link = Exact
	r.Previous.Account = r.Account
	p.Global.Issue = Deny
	assertReason(t, EvaluateWithPopulation(r, p, f, rules), "operation_denied")
}

func TestPopulationDiagnostics(t *testing.T) {
	f := exampleFacts()
	pq := []Algorithm{{Name: "ML-DSA-65"}}
	for _, tc := range []struct {
		op     Operation
		reason string
	}{
		{Issue, "SUBJECT_ALGORITHM_DENIED"}, {Renew, "REKEY_REQUIRED"}, {Rekey, "SUBJECT_ALGORITHM_DENIED"},
	} {
		f.Operation = tc.op
		if tc.op != Issue {
			f.PreviousGeneration = f.Generation
		}
		rules := exampleRules(f)
		w := &rules.Policy.Windows[0]
		w.Profiles = pq
		start := f.Now.AddDate(0, 1, 0)
		if tc.op == Renew {
			extra := *w
			extra.ID = "later"
			extra.Operation = Rekey
			extra.Start = start
			rules.Policy.Windows = append(rules.Policy.Windows, extra)
		}
		before, _ := json.Marshal(rules)
		d := EvaluatePopulation(f, rules)
		assertReason(t, d, tc.reason)
		if !slices.Equal(d.Profiles, pq) || d.Subject != f.Subject {
			t.Fatal(d)
		}
		if tc.op == Renew && (!slices.Equal(d.RekeyProfiles, pq) || !d.RekeyStart.Equal(start)) {
			t.Fatal(d)
		}
		if !reflect.DeepEqual(d, EvaluatePopulation(f, rules)) {
			t.Fatal("nondeterministic simulation")
		}
		d.Profiles[0].Name = "different"
		after, _ := json.Marshal(rules)
		if string(before) != string(after) {
			t.Fatal("mutable result aliases policy")
		}
	}
}

func TestPopulationWindowDiagnostics(t *testing.T) {
	f := exampleFacts()
	p := exampleRules(f).Policy
	w := p.Windows[0]
	w.ID = "new-key"
	w.Operation = Rekey
	w.Start = f.Now.Add(time.Hour)
	p.Windows = append(p.Windows, w)
	d := PopulationWindow(p, Renew, f.Now, f.Generation)
	if d.Reason != "NO_ACTIVE_WINDOW" || !d.RekeyStart.Equal(w.Start) || !slices.Equal(d.RekeyProfiles, w.Profiles) {
		t.Fatal(d)
	}
	d.RekeyProfiles[0] = Algorithm{}
	if w.Profiles[0] != f.Subject {
		t.Fatal("borrowed mutable policy")
	}
	d = PopulationWindow(p, Issue, f.Now, [16]byte{})
	if d.Reason != "" || d.WindowID != "normal" || d.Generation != f.Generation || d.PolicyVersion != p.Version {
		t.Fatal(d)
	}
}
