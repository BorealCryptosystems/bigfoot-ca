// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPopulationStrictJSON(t *testing.T) {
	var w Window
	if err := json.Unmarshal([]byte(`{"start":"2028-07-01T03:30:00+03:30","maxSeconds":1}`), &w); err != nil ||
		w.Start.Location() != time.UTC || w.Start.Hour() != 0 || w.Start.Minute() != 0 {
		t.Fatal(err, w)
	}
	for _, bad := range []string{
		`{"maxSeconds":0}`, `{"maxSeconds":-2}`, `{"maxSeconds":null}`,
		`{"allow":false,"Allow":true}`, `{"allow":true,"allow":false}`, `{"unknown":true}`,
		`{"start":"0001-01-01T00:00:00Z"}`, `{"start":"2028-07-01T01:30:00-00:00"}`,
		`{"end":"2028-07-01T00:00:00+24:00"}`, `{"deadline":"2028-07-01T00:00:00.01Z"}`,
		`{"profiles":[{"Name":"RSA","name":"ML-DSA-65"}]}`,
	} {
		if json.Unmarshal([]byte(bad), &w) == nil {
			t.Fatal(bad)
		}
	}
	f := exampleFacts()
	p := exampleRules(f)
	p.Restrictions = []Restriction{exampleRestriction(f)}
	p.Exceptions = []Exemption{exampleExemption(f)}
	s, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var decoded PopulationRules
	if err := json.Unmarshal(s, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePopulationRules(decoded); err != nil {
		t.Fatal(err)
	}
}

func TestPopulationExemptionOverlap(t *testing.T) {
	f := exampleFacts()
	f.Operation = Renew
	a := exampleExemption(f)
	b := a
	b.ID = "other"
	a.Group = f.Group
	a.PredecessorSHA256 = strings.Repeat("a", 64)
	b.Profile = f.Subject
	for _, items := range [][]Exemption{{a, b}, {b, a}} {
		if checkExemptionScopes(items) == nil {
			t.Fatal("overlapping grants accepted")
		}
	}
	b.Group = "different"
	if err := checkExemptionScopes([]Exemption{a, b}); err != nil {
		t.Fatal(err)
	}
}

func FuzzPopulationExpression(f *testing.F) {
	for _, s := range []string{`group="a"`, `NOT bits>=2048`, `NOT (status="valid" AND ku="digitalSignature")`, `serial = "11"`, strings.Repeat("(", 100)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, query string) {
		q := SelectionFilter{Expression: query}
		at := exampleFacts().Now
		m, err := CompileSelection(q, at)
		if err == nil {
			if len(query) > 8192 {
				t.Fatal("accepted oversize filter")
			}
			if _, err := m.Finish(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestPopulationNoBlockedRekeyAdvice(t *testing.T) {
	f := exampleFacts()
	f.Operation = Renew
	f.PreviousGeneration = f.Generation
	p := exampleRules(f)
	p.Policy.Windows[0].Profiles = []Algorithm{{Name: "ML-DSA-65"}}
	w := p.Policy.Windows[0]
	w.ID = "replacement"
	w.Operation = Rekey
	p.Policy.Windows = append(p.Policy.Windows, w)
	r := exampleRestriction(f)
	r.State = Prohibit
	r.Operations = []Operation{Rekey}
	r.Profile = w.Profiles[0]
	r.AllowException = false
	p.Restrictions = []Restriction{r}
	d := EvaluatePopulation(f, p)
	assertReason(t, d, "REKEY_REQUIRED")
	if len(d.RekeyProfiles) != 0 {
		t.Fatal("suggested a prohibited profile")
	}
}
