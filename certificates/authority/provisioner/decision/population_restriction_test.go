// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
)

func exampleRestriction(f PopulationFacts) Restriction {
	return Restriction{
		ID: "legacy", Version: 2, State: Restrict, AllowException: true,
		Author: "operator", Reason: "phase out", Operations: []Operation{f.Operation},
		Roles: []CryptoRole{SubjectKey}, Profile: f.Subject,
	}
}

func exampleExemption(f PopulationFacts) Exemption {
	return Exemption{
		ID: "temporary", Version: 1, TargetVersion: 2, RestrictionID: "legacy",
		Operation: f.Operation, Author: "operator", Approver: "reviewer",
		Reason: "transition", Start: f.Now, End: f.Now.AddDate(0, 0, 1),
		MaxSeconds: 30 * 86400,
	}
}

func TestPopulationRestrictions(t *testing.T) {
	f := exampleFacts()
	r := exampleRestriction(f)
	r.AllowException = false
	for _, tc := range []struct {
		state  RestrictionState
		reason string
		review bool
	}{
		{Unrestricted, "", false}, {Watch, "", true}, {Deprecated, "", true},
		{Restrict, "ALGORITHM_RESTRICTED", false}, {Prohibit, "ALGORITHM_PROHIBITED", false},
	} {
		r.State = tc.state
		rules := PopulationRules{Restrictions: []Restriction{r}}
		d := EvaluatePopulation(f, rules)
		assertReason(t, d, tc.reason)
		if d.ReviewDue != tc.review || len(d.Restrictions) != 1 && r.State != Unrestricted {
			t.Fatal(d)
		}
	}
	r.State = Deprecated
	r.BlockAt = f.Now.Add(time.Minute)
	r.End = r.BlockAt.Add(time.Hour)
	rules := PopulationRules{Restrictions: []Restriction{r}}
	d := EvaluatePopulation(f, rules)
	assertReason(t, d, "")
	if !d.NextChange.Equal(r.BlockAt) {
		t.Fatal(d)
	}
	f.Now = r.BlockAt
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_RESTRICTED")
	f.Now = r.End
	assertReason(t, EvaluatePopulation(f, rules), "")
	r.End = r.BlockAt
	if ValidateRestrictions([]Restriction{r}, nil) == nil {
		t.Fatal("impossible schedule admitted")
	}
	r.State = Prohibit
	r.BlockAt = time.Time{}
	r.End = time.Time{}
	deny := r
	deny.ID = "absolute"
	for _, set := range [][]Restriction{{rules.Restrictions[0], deny}, {deny, rules.Restrictions[0]}} {
		d = EvaluatePopulation(f, PopulationRules{Restrictions: set})
		assertReason(t, d, "ALGORITHM_PROHIBITED")
	}
}

func TestPopulationRoleSeparation(t *testing.T) {
	f := exampleFacts()
	f.Operation = Rekey
	f.PreviousGeneration = [16]byte{2}
	r := exampleRestriction(f)
	r.AllowException = false
	r.State = Prohibit
	f.Subject = Algorithm{Name: "ML-DSA-65"}
	f.Uses = []CryptoUse{{Role: HolderProof, Algorithm: r.Profile, Generation: uuid.UUID(f.PreviousGeneration).String()}}
	rules := exampleRules(f)
	rules.Restrictions = []Restriction{r}
	assertReason(t, EvaluatePopulation(f, rules), "")
	rules.Restrictions[0].Roles = []CryptoRole{HolderProof}
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_PROHIBITED")
	rules.Restrictions[0].Generation = uuid.UUID(f.Generation).String()
	assertReason(t, EvaluatePopulation(f, rules), "")
	rules.Restrictions[0].Generation = ""
	f.Uses = nil
	assertReason(t, EvaluatePopulation(f, rules), "CRYPTO_FACTS_REQUIRED")
	rules.Restrictions[0].Roles = []CryptoRole{IssuerKey}
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_PROHIBITED")
	rules.Restrictions[0].Roles = []CryptoRole{ReplacementKey}
	assertReason(t, EvaluatePopulation(f, rules), "")
	rules.Restrictions[0].Profile = f.Subject
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_PROHIBITED")
	rules.Restrictions[0].Roles = []CryptoRole{CertificateSignature}
	rules.Restrictions[0].Hash = "SHA-256"
	rules.Restrictions[0].Profile = f.Signer
	assertReason(t, EvaluatePopulation(f, rules), "CRYPTO_FACTS_REQUIRED")
	f.Uses = []CryptoUse{{Role: CertificateSignature, Algorithm: f.Signer, Hash: "SHA-256"}}
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_PROHIBITED")
	f.Uses[0].Hash = "SHA-384"
	assertReason(t, EvaluatePopulation(f, rules), "")
	f.Uses[0].Algorithm = f.Subject
	assertReason(t, EvaluatePopulation(f, rules), "INVALID_FACTS")
}

func TestPopulationChainRestrictions(t *testing.T) {
	f := exampleFacts()
	r := exampleRestriction(f)
	r.Profile = Algorithm{}
	r.Family = "RSA"
	r.Bits = 3072
	alg := Algorithm{Name: "RSA", Bits: 3072}
	for _, role := range []CryptoRole{TrustAnchor, ChainSignature, HistoricalVerification} {
		r.Roles = []CryptoRole{role}
		rules := PopulationRules{Restrictions: []Restriction{r}}
		f.Uses = nil
		assertReason(t, EvaluatePopulation(f, rules), "CRYPTO_FACTS_REQUIRED")
		f.Uses = []CryptoUse{{Role: role, Algorithm: alg}}
		assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_RESTRICTED")
		f.Uses[0].Algorithm.Bits = 4096
		assertReason(t, EvaluatePopulation(f, rules), "")
	}
	f.Operation = PublishCRL
	f.Signer = alg
	f.Subject = Algorithm{}
	f.NotBefore = time.Time{}
	f.NotAfter = time.Time{}
	f.Uses = nil
	r.Operations = []Operation{PublishCRL}
	r.Roles = []CryptoRole{CRLSignature}
	assertReason(t, EvaluatePopulation(f, PopulationRules{Restrictions: []Restriction{r}}), "ALGORITHM_RESTRICTED")
	r.Operations = []Operation{Revoke}
	if ValidateRestrictions([]Restriction{r}, nil) == nil {
		t.Fatal("restriction on revocation recording")
	}
}

func TestPopulationCompositeComponents(t *testing.T) {
	f := exampleFacts()
	r := exampleRestriction(f)
	for _, p := range composite.Profiles() {
		name, err := p.Name()
		if err != nil {
			t.Fatal(err)
		}
		a := Algorithm{Name: name}
		parts := AlgorithmComponents(a)
		if len(parts) != 2 || AlgorithmFamily(parts[0]) != "ML-DSA" || !validComponent(parts[1]) {
			t.Fatalf("signature %s: %v", name, parts)
		}
	}
	for _, p := range compositekem.Profiles() {
		a := Algorithm{Name: string(p)}
		parts := AlgorithmComponents(a)
		if len(parts) != 2 || AlgorithmFamily(parts[0]) != "ML-KEM" || !validComponent(parts[1]) {
			t.Fatalf("encapsulation %s: %v", p, parts)
		}
	}
	name, err := composite.MLDSA65P256.Name()
	if err != nil {
		t.Fatal(err)
	}
	f.Subject = Algorithm{Name: name}
	assertReason(t, EvaluatePopulation(f, PopulationRules{Restrictions: []Restriction{r}}), "")
	r.Component = r.Profile
	r.Profile = Algorithm{}
	assertReason(t, EvaluatePopulation(f, PopulationRules{Restrictions: []Restriction{r}}), "ALGORITHM_RESTRICTED")
	r.Component.Curve = "P-384"
	assertReason(t, EvaluatePopulation(f, PopulationRules{Restrictions: []Restriction{r}}), "")
}

func TestPopulationExemptionLifetime(t *testing.T) {
	f := exampleFacts()
	f.Operation = Renew
	f.PreviousGeneration = f.Generation
	f.PredecessorSHA256 = strings.Repeat("a", 64)
	r := exampleRestriction(f)
	e := exampleExemption(f)
	e.Generation = uuid.UUID(f.Generation).String()
	e.Profile = f.Subject
	e.PredecessorSHA256 = f.PredecessorSHA256
	rules := PopulationRules{Restrictions: []Restriction{r}, Exceptions: []Exemption{e}}
	before := f
	before.Now = before.Now.Add(-time.Nanosecond)
	assertReason(t, EvaluatePopulation(before, rules), "ALGORITHM_RESTRICTED")
	d := EvaluatePopulation(f, rules)
	assertReason(t, d, "")
	if !d.NotAfter.Equal(f.NotBefore.Add(30*24*time.Hour)) || !d.NextChange.Equal(e.End) ||
		!slices.Equal(d.Exceptions, []RuleReference{{ID: e.ID, Version: e.Version}}) || len(d.Restrictions) != 1 {
		t.Fatal(d)
	}
	f.Group = "another"
	assertReason(t, EvaluatePopulation(f, rules), "")
	rules.Exceptions[0].Group = "applications"
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_RESTRICTED")
	f.Group = "applications"
	f.PredecessorSHA256 = strings.Repeat("b", 64)
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_RESTRICTED")
	f.PredecessorSHA256 = e.PredecessorSHA256
	f.Now = e.End
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_RESTRICTED")
	f.Now = e.Start
	rules.Exceptions = nil
	assertReason(t, EvaluatePopulation(f, rules), "ALGORITHM_RESTRICTED")
	rules.Exceptions = []Exemption{e}
	rules.Restrictions[0].Version++
	assertReason(t, EvaluatePopulation(f, rules), "INVALID_POLICY")
}

func TestPopulationNoExemptionEscalation(t *testing.T) {
	f := exampleFacts()
	for name, change := range map[string]func(*Restriction, *Exemption){
		"prohibited":             func(r *Restriction, e *Exemption) { r.State = Prohibit },
		"no exemption":           func(r *Restriction, e *Exemption) { r.AllowException = false },
		"open ended":             func(r *Restriction, e *Exemption) { e.End = time.Time{} },
		"unknown":                func(r *Restriction, e *Exemption) { e.RestrictionID = "unrelated" },
		"missing approval":       func(r *Restriction, e *Exemption) { e.Approver = "" },
		"missing justification":  func(r *Restriction, e *Exemption) { e.Reason = "" },
		"empty scope":            func(r *Restriction, e *Exemption) { r.Roles = nil },
		"mismatched operation":   func(r *Restriction, e *Exemption) { e.Operation = Renew },
		"issue with predecessor": func(r *Restriction, e *Exemption) { e.PredecessorSHA256 = strings.Repeat("a", 64) },
		"negative maximum":       func(r *Restriction, e *Exemption) { e.MaxSeconds = -1 },
		"ambiguous target":       func(r *Restriction, e *Exemption) { e.WindowID = "bad" },
	} {
		t.Run(name, func(t *testing.T) {
			r, e := exampleRestriction(f), exampleExemption(f)
			change(&r, &e)
			if ValidateRestrictions([]Restriction{r}, []Exemption{e}) == nil {
				t.Fatal("invalid exception accepted")
			}
		})
	}
	r, e := exampleRestriction(f), exampleExemption(f)
	second := e
	second.ID = "second"
	second.Group = f.Group
	if ValidateRestrictions([]Restriction{r}, []Exemption{e, second}) == nil {
		t.Fatal("ambiguous scopes")
	}
	second.Start = e.End
	second.End = second.Start.Add(time.Hour)
	if err := ValidateRestrictions([]Restriction{r}, []Exemption{e, second}); err != nil {
		t.Fatal(err)
	}
	absolute := r
	absolute.ID = "critical"
	absolute.AllowException = false
	absolute.State = Prohibit
	d := EvaluatePopulation(f, PopulationRules{Restrictions: []Restriction{r, absolute}, Exceptions: []Exemption{e}})
	assertReason(t, d, "ALGORITHM_PROHIBITED")
	if len(d.Exceptions) != 0 || len(d.Restrictions) != 2 {
		t.Fatal(d)
	}
}

func TestPopulationWindowException(t *testing.T) {
	f := exampleFacts()
	rules := exampleRules(f)
	w := &rules.Policy.Windows[0]
	w.AllowProfileException = true
	w.Profiles = []Algorithm{{Name: "Ed25519"}}
	e := exampleExemption(f)
	e.WindowID = w.ID
	e.RestrictionID = ""
	e.TargetVersion = rules.Policy.Version
	e.Group = f.Group
	e.Profile = f.Subject
	rules.Exceptions = []Exemption{e}
	assertReason(t, EvaluatePopulation(f, rules), "")
	f.Now = e.End
	assertReason(t, EvaluatePopulation(f, rules), "SUBJECT_ALGORITHM_DENIED")
	w.AllowProfileException = false
	assertReason(t, EvaluatePopulation(f, rules), "INVALID_POLICY")
}

func TestPopulationReturnEligibility(t *testing.T) {
	f := exampleFacts()
	f.Operation = Rekey
	f.PreviousGeneration = [16]byte{2}
	current := exampleRules(f)
	destination := exampleRules(f)
	destination.Policy.Group = "origin"
	destination.Policy.Windows[0].MaxSeconds = 7200
	source, target := EvaluateRekeyReturn(f, current, destination, "origin")
	assertReason(t, source, "")
	if target.Allowed() {
		t.Fatal("implicit return")
	}
	current.Policy.ReturnToOriginOnCompliantRekey = true
	source, target = EvaluateRekeyReturn(f, current, destination, "origin")
	assertReason(t, source, "")
	assertReason(t, target, "")
	if !source.NotAfter.Equal(f.NotBefore.Add(2*time.Hour)) || !source.NotAfter.Equal(target.NotAfter) || target.Group != "origin" {
		t.Fatal(source, target)
	}
	source, _ = EvaluateRekeyReturn(f, current, destination, "unknown")
	assertReason(t, source, "RETURN_TARGET_DENIED")
	current.Restrictions = []Restriction{exampleRestriction(f)}
	current.Exceptions = []Exemption{exampleExemption(f)}
	source, _ = EvaluateRekeyReturn(f, current, destination, "origin")
	assertReason(t, source, "RETURN_TARGET_DENIED")
	current.Exceptions = nil
	current.Restrictions = nil
	destination.Policy.Windows[0].Profiles = []Algorithm{{Name: "Ed25519"}}
	source, _ = EvaluateRekeyReturn(f, current, destination, "origin")
	assertReason(t, source, "RETURN_TARGET_DENIED")
}
