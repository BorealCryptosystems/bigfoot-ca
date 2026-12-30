// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestIndependentOperationExceptions(t *testing.T) {
	r, p := validRequest()
	p.CertificateSigning = ByException
	issue, renew := *exceptionFor(r, Issue), *exceptionFor(r, Renew)
	issue.EndsAt = r.Now.Add(time.Minute)
	renew.EndsAt = r.Now.Add(2 * time.Minute)
	p.Exceptions = []Exception{issue, renew}
	if !p.ValidRow(r.Now, 256) {
		t.Fatal("independent grants rejected")
	}
	check(t, r, p, Issue)
	r.Intent, r.Proof, r.Previous = Renew, Holder, previous(r, SameKey)
	check(t, r, p, Renew)
	r.Intent, r.Proof, r.Previous = Rekey, HolderAndNewKey, previous(r, NewKey)
	check(t, r, p, "")
	r.Intent, r.Proof, r.Previous = Renew, Holder, previous(r, SameKey)
	r.Now = issue.EndsAt
	if !p.ValidRow(r.Now, 256) {
		t.Fatal("expired issue grant disabled the independent renew grant")
	}
	check(t, r, p, Renew)
	r.Intent, r.Proof, r.Previous = Issue, SignedRequest, nil
	check(t, r, p, "")
	r.Intent, r.Proof, r.Previous = Renew, Holder, previous(r, SameKey)
	p.Exceptions[1].ReviewAt = r.Now
	if result := Evaluate(r, p); !result.Allowed() || !result.ReviewDue {
		t.Fatal("review date interrupted renewal", result)
	}
	r.Now = renew.EndsAt
	check(t, r, p, "")
	r.Now = issue.EndsAt
	r.SignerKey = Blocked
	check(t, r, p, "")
}

func TestOperationExceptionRepresentations(t *testing.T) {
	r, p := validRequest()
	p.CertificateSigning = ByException
	p.Exception = exceptionFor(r, Issue)
	legacy, err := json.Marshal(p)
	if err != nil || bytes.Contains(legacy, []byte(`"Exceptions"`)) {
		t.Fatal("historical encoding changed", err)
	}
	var decoded Policy
	if err := json.Unmarshal(legacy, &decoded); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(decoded)
	if err != nil || !bytes.Equal(legacy, again) {
		t.Fatal("historical policy was rewritten", err)
	}
	check(t, r, decoded, Issue)
	p.Exceptions = []Exception{*p.Exception}
	if p.ValidRow(r.Now, 256) || Evaluate(r, p).Allowed() {
		t.Fatal("mixed historical and collection forms accepted")
	}
	p.Exception = nil
	p.Exceptions = append(p.Exceptions, p.Exceptions[0])
	if p.ValidRow(r.Now, 256) || Evaluate(r, p).Allowed() {
		t.Fatal("duplicate operation accepted")
	}
	p.Exceptions = p.Exceptions[:1]
	copy := p.Clone()
	copy.Exceptions[0].Scope.Population = "other"
	inspection := p.ExceptionGrants()
	inspection[0].Approved = false
	if p.Exceptions[0].Scope.Population != r.Scope.Population || !p.Exceptions[0].Approved {
		t.Fatal("inspection or authorization shared mutable grants")
	}
	check(t, r, p, Issue)
	p.CertificateSigning = Forbidden
	check(t, r, p, "")
	if p.ValidRow(r.Now, 256) {
		t.Fatal("exception attached to forbidden signing status")
	}
}
