// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/x509"
	"testing"
	"time"
)

func exceptionFor(r Request, op Operation) *Exception {
	return &Exception{
		Scope:         r.Scope,
		Operation:     op,
		Approved:      true,
		Owner:         "operator",
		Reason:        "migration",
		RiskReference: "review",
		ReviewAt:      r.Now.Add(time.Hour),
	}
}

func publication() (Request, Policy) {
	r, p := validRequest()
	r.Scope.Protocol = Publisher
	r.Scope.Subject = Profile{}
	r.Key = 0
	r.Proof = AuthorizedPublication
	r.Intent = PublishCRL
	r.State = RevocationOnly
	r.LeafReady = false
	p.Scope = r.Scope
	p.Global = Rights{PublishCRL: Allow}
	p.CRLSigning = Permitted
	p.CertificateSigning = Forbidden
	return r, p
}

func TestRuleConflicts(t *testing.T) {
	// Exhaust every tuple of four levels, including one unknown value at
	// each level. Precedence cannot depend on the order of matching rules.
	for code := 0; code < 256; code++ {
		r, p := validRequest()
		fields := [...]*Permission{&p.Global.Issue, &p.Provisioner.Issue, &p.Population.Issue, &p.Issuer.Issue}
		grant, blocked := false, false
		for i, field := range fields {
			*field = Permission((code >> (2 * i)) & 3)
			grant = grant || *field == Allow
			blocked = blocked || *field == Deny || *field > Deny
		}
		var want Operation
		if grant && !blocked {
			want = Issue
		}
		check(t, r, p, want)
	}
}

func TestRedactedReasons(t *testing.T) {
	const marker = "untrusted\nvalue"
	r, p := validRequest()
	for _, tc := range []struct {
		mutate func(*Request, *Policy)
		reason string
	}{
		{func(r *Request, p *Policy) { r.Scope.Population = marker }, "scope_denied"},
		{func(r *Request, p *Policy) {
			r.Scope.Signer = Algorithm{Name: marker}
			p.Scope = r.Scope
		}, "unknown_signer"},
		{func(r *Request, p *Policy) {
			r.Scope.Subject.Algorithm = Algorithm{Name: marker}
			p.Scope = r.Scope
		}, "invalid_subject"},
		{func(r *Request, p *Policy) { r.Account = marker }, "protocol_denied"},
		{func(r *Request, p *Policy) { r.Intent = marker }, "operation_denied"},
		{func(r *Request, p *Policy) {
			p.CertificateSigning = ByException
			p.Exception = exceptionFor(*r, Issue)
			p.Exception.Reason = marker
		}, "exception_required"},
		{func(r *Request, p *Policy) {
			r.Intent = Renew
			r.Proof = Holder
			r.Previous = previous(*r, SameKey)
			r.Previous.Provisioner = marker
		}, "invalid_predecessor"},
	} {
		request, policy := r, p
		tc.mutate(&request, &policy)
		if got := Evaluate(request, policy); got != (Result{Reason: tc.reason}) {
			t.Fatalf("unexpected public result %+v", got)
		}
	}
}

func TestKeyBansAcrossOperations(t *testing.T) {
	for _, protocol := range []Protocol{Native, ACME} {
		for _, op := range []Operation{Issue, Renew, Rekey} {
			r, p := validRequest()
			if protocol == ACME {
				asOrder(&r, &p)
			} else {
				r.Intent = op
				switch op {
				case Renew:
					r.Proof = Holder
				case Rekey:
					r.Proof = HolderAndNewKey
				}
			}
			switch op {
			case Renew:
				r.Previous = previous(r, SameKey)
			case Rekey:
				r.Previous = previous(r, NewKey)
			}
			p.Exception = exceptionFor(r, op)
			p.CertificateSigning = ByException
			check(t, r, p, op)
			for _, bad := range []KeyState{0, Blocked, WrongRole, 255} {
				r.Key = bad
				check(t, r, p, "")
			}
		}
	}
}

func TestStateAndSignatureUsage(t *testing.T) {
	for _, state := range []IssuerState{0, Prepared, Retired, Restricted, RevocationOnly, 255} {
		r, p := validRequest()
		r.State = state
		check(t, r, p, "")
		p.Issuer.Issue = Allow
		if state == Restricted {
			check(t, r, p, Issue)
		} else {
			check(t, r, p, "")
		}
	}
	r, p := validRequest()
	r.State = RevocationOnly
	r.Intent, r.Proof = Revoke, AuthorizedRevocation
	r.Key, r.SignerKey = 0, Blocked
	r.SigningReady, r.LeafReady = false, false
	p.CertificateSigning, p.CRLSigning = Forbidden, Forbidden
	check(t, r, p, Revoke)
	p.Global.Revoke = Deny
	check(t, r, p, "")

	r, p = publication()
	check(t, r, p, PublishCRL)
	p.CRLSigning = Forbidden
	check(t, r, p, "")
	p.CRLSigning = ByException
	p.Exception = exceptionFor(r, PublishCRL)
	check(t, r, p, PublishCRL)
	p.Exception.Operation = Issue
	check(t, r, p, "")
	p.CRLSigning = Permitted
	r.SignerKey = Blocked
	check(t, r, p, "")
	r.SignerKey = Clear
	r.SigningReady = false
	check(t, r, p, "")
	r.SigningReady = true
	r.Proof = AuthorizedRevocation
	check(t, r, p, "")
	r.Proof = AuthorizedPublication
	p.Global = Rights{Revoke: Allow}
	check(t, r, p, "")
}

func TestExceptionScopeAndPriority(t *testing.T) {
	r, p := validRequest()
	p.CertificateSigning = ByException
	check(t, r, p, "")
	p.Exception = exceptionFor(r, Issue)
	check(t, r, p, Issue)
	if Evaluate(r, p).ReviewDue {
		t.Fatal("premature review")
	}
	r.Now = p.Exception.ReviewAt
	check(t, r, p, Issue)
	if !Evaluate(r, p).ReviewDue {
		t.Fatal("missing review alert")
	}
	r.Now = r.Now.Add(time.Hour)
	check(t, r, p, Issue)
	p.Exception.EndsAt = r.Now
	check(t, r, p, "")
	for _, mutate := range []func(*Exception){
		func(e *Exception) { e.Scope.Generation[0] = 9 },
		func(e *Exception) { e.Scope.Population = "other" },
		func(e *Exception) { e.Scope.Provisioner = "other" },
		func(e *Exception) { e.Scope.Signer.Curve = "P-521" },
		func(e *Exception) { e.Scope.Subject.Extended = 1 << x509.ExtKeyUsageServerAuth },
		func(e *Exception) { e.Approved = false },
		func(e *Exception) { e.ReviewAt = time.Time{} },
		func(e *Exception) { e.Operation = Rekey },
		func(e *Exception) { e.Owner = "owner\n" },
		func(e *Exception) { e.RiskReference = "" },
		func(e *Exception) { e.Reason = " " },
	} {
		p.Exception = exceptionFor(r, Issue)
		mutate(p.Exception)
		check(t, r, p, "")
	}
	p.Exception = exceptionFor(r, Issue)
	p.CertificateSigning = Forbidden
	check(t, r, p, "")
	p.CertificateSigning = ByException
	for _, state := range []KeyState{0, Blocked, WrongRole, 255} {
		r.Key = state
		check(t, r, p, "")
		r.Key, r.SignerKey = Clear, state
		check(t, r, p, "")
		r.SignerKey = Clear
	}
}

func TestRecheckBothRevisions(t *testing.T) {
	r, p := validRequest()
	asOrder(&r, &p)
	r.Previous = previous(r, SameKey)
	allowed := EvaluateBoth(r, p, p)
	if !allowed.Allowed() || allowed.Operation != Renew {
		t.Fatal(allowed)
	}
	q := p
	q.Global.Renew = Deny
	if EvaluateBoth(r, p, q).Allowed() || EvaluateBoth(r, q, p).Allowed() {
		t.Fatal("policy widening")
	}
	q = p
	q.AllowOverlap = true
	r.Previous.Link = Overlap
	if EvaluateBoth(r, p, q).Allowed() || EvaluateBoth(r, q, p).Allowed() {
		t.Fatal("link widening")
	}
	r.Previous.Link = Exact
	q = p
	q.CertificateSigning = ByException
	q.Exception = exceptionFor(r, Renew)
	q.Exception.ReviewAt = r.Now
	if !EvaluateBoth(r, p, q).ReviewDue || !EvaluateBoth(r, q, p).ReviewDue {
		t.Fatal("lost review alert")
	}
	r.Key = Blocked
	if EvaluateBoth(r, p, q).Allowed() {
		t.Fatal("stale preflight allowed a compromised key")
	}
	r.Key = Clear
	r.Now = r.Previous.NotAfter.Add(time.Nanosecond)
	q.GraceSeconds, q.MaxGraceSeconds = 60, 60
	if EvaluateBoth(r, p, q).Allowed() || EvaluateBoth(r, q, p).Allowed() {
		t.Fatal("grace widening")
	}
}

func TestCompositeReplacement(t *testing.T) {
	for _, name := range []string{"id-MLDSA44-Ed25519-SHA512", "id-MLKEM768-RSA2048-SHA3-256"} {
		r, p := validRequest()
		asOrder(&r, &p)
		r.Scope.Subject.Algorithm = Algorithm{Name: name}
		if r.Scope.Subject.Algorithm.kem() {
			r.Scope.Subject.Usage = x509.KeyUsageKeyEncipherment
			r.Proof = OrderAndKEM
		}
		p.Scope = r.Scope
		r.Previous = previous(r, SharedComponent)
		check(t, r, p, "")
		r.Previous.Relation = NewKey
		check(t, r, p, Rekey)
		r.Previous.Relation = SharedComponent
		r.Previous.Status = Revoked
		// An ordinary revocation bars this pair, not each healthy component.
		check(t, r, p, Issue)
		r.Key = Blocked
		check(t, r, p, "")
		r.Key = Clear
		r.Previous.Relation = SameKey
		check(t, r, p, "")
		r.Previous.Status = 0
		check(t, r, p, "")
	}
}

func TestHolderCredentialState(t *testing.T) {
	for _, op := range []Operation{Renew, Rekey} {
		r, p := validRequest()
		r.Intent, r.Proof = op, Holder
		r.Previous = previous(r, SameKey)
		if op == Rekey {
			r.Proof = HolderAndNewKey
			r.Previous.Relation = NewKey
		}
		check(t, r, p, op)
		for _, state := range []KeyState{0, Blocked, WrongRole, 255} {
			r.Previous.Key = state
			if got := Evaluate(r, p); got != (Result{Reason: "predecessor_key_denied"}) {
				t.Fatalf("%s with credential state %d: %+v", op, state, got)
			}
		}
	}
	r, p := validRequest()
	asOrder(&r, &p)
	r.Previous = previous(r, SameKey)
	r.Previous.Key = Blocked
	check(t, r, p, "")
	r.Previous.Relation = NewKey
	check(t, r, p, Rekey)
	r.Previous.Status = Revoked
	check(t, r, p, Issue)
	r.Key = Blocked
	check(t, r, p, "")
}

func TestHistoricalRevocation(t *testing.T) {
	r, p := validRequest()
	r.Intent, r.Proof = Revoke, AuthorizedRevocation
	r.Key, r.SignerKey = 0, Blocked
	r.SigningReady, r.LeafReady = false, false
	r.Scope.Signer = Algorithm{Name: "ECDSA", Curve: "P-224"}
	r.Scope.Subject = Profile{
		Algorithm: Algorithm{Name: "RSA", Bits: 1024},
		Usage:     x509.KeyUsageKeyEncipherment,
	}
	p.Scope = r.Scope
	p.Global = Rights{Revoke: Allow}
	p.CertificateSigning, p.CRLSigning = Forbidden, Forbidden
	for _, state := range []IssuerState{Prepared, Active, Restricted, RevocationOnly, Retired} {
		r.State = state
		check(t, r, p, Revoke)
		p.Issuer.Revoke = Deny
		check(t, r, p, "")
		p.Issuer.Revoke = Inherit
	}
	for _, change := range []func(*Request){
		func(r *Request) { r.State = 0 },
		func(r *Request) { r.State = 255 },
		func(r *Request) { r.Scope.Signer = Algorithm{} },
		func(r *Request) { r.Scope.Subject = Profile{} },
		func(r *Request) { r.Scope.Subject.Algorithm.Name = " " },
		func(r *Request) { r.Scope.Provisioner = "" },
		func(r *Request) { r.Scope.Population = "" },
		func(r *Request) { r.Scope.Generation = [16]byte{} },
		func(r *Request) { r.Scope.Protocol = Publisher },
		func(r *Request) { r.Account = "foreign" },
		func(r *Request) { r.Authorized = false },
		func(r *Request) { r.Proof = AuthorizedPublication },
		func(r *Request) { r.Previous = previous(*r, SameKey) },
	} {
		bad, policy := r, p
		change(&bad)
		policy.Scope = bad.Scope
		check(t, bad, policy, "")
	}
	order, policy := r, p
	order.Scope.Protocol = ACME
	policy.Scope = order.Scope
	order.Account = "tenant"
	check(t, order, policy, Revoke)
	order.Account = " "
	if got := Evaluate(order, policy); got != (Result{Reason: "protocol_denied"}) {
		t.Fatalf("malformed account in revocation: %+v", got)
	}

	r.Scope.Subject.Algorithm.Bits = 2048
	check(t, r, p, "")
	p.Scope = r.Scope
	p.Global.Revoke = Inherit
	check(t, r, p, "")
	r, p = publication()
	r.State = Retired
	check(t, r, p, "")
}

func TestHistoricalLinkLimits(t *testing.T) {
	r, p := validRequest()
	asOrder(&r, &p)
	r.Previous = previous(r, NewKey)
	r.Previous.Status = Revoked
	p.GraceSeconds, p.MaxGraceSeconds = 3, 3
	r.Now = r.Previous.NotAfter.Add(3 * time.Second)
	check(t, r, p, Issue)
	r.Now = r.Now.Add(time.Nanosecond)
	if got := Evaluate(r, p); got != (Result{Reason: "outside_window"}) {
		t.Fatalf("revoked beyond grace: %+v", got)
	}
	r.Previous = previous(r, SharedComponent)
	for _, status := range []CertificateStatus{Current, Revoked} {
		r.Previous.Status = status
		if got := Evaluate(r, p); got != (Result{Reason: "invalid_key_relation"}) {
			t.Fatalf("partial sharing between standalone keys: %+v", got)
		}
	}
}

func TestProfileValidation(t *testing.T) {
	for _, bad := range []Algorithm{
		{}, {Name: "RSA", Bits: 1024}, {Name: "RSA", Bits: 2049}, {Name: "RSA", Bits: 4096, Curve: "P-256"},
		{Name: "ECDSA"}, {Name: "ECDSA", Curve: "P-224"}, {Name: "ECDSA", Curve: "P-256", Bits: 256},
		{Name: "Ed25519", Bits: 256}, {Name: "ML-DSA-65", Bits: 65}, {Name: "ml-dsa-65"}, {Name: "ML-DSA-65\x00"},
		{Name: "ML-KEM-768", Curve: "P-521"}, {Name: "SLH-DSA"}, {Name: "classic"},
	} {
		r, p := validRequest()
		r.Scope.Signer = bad
		p.Scope = r.Scope
		check(t, r, p, "")
		r, p = validRequest()
		r.Scope.Subject.Algorithm = bad
		p.Scope = r.Scope
		check(t, r, p, "")
	}
	r, p := validRequest()
	for _, ku := range []x509.KeyUsage{0, x509.KeyUsageCertSign, x509.KeyUsageCRLSign, x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		x509.KeyUsageDigitalSignature | x509.KeyUsageEncipherOnly, x509.KeyUsageDigitalSignature | 1<<12} {
		r.Scope.Subject.Usage = ku
		p.Scope = r.Scope
		check(t, r, p, "")
	}
	for _, eku := range [][]x509.ExtKeyUsage{{}, {-1}, {0}, {x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageClientAuth}, {256}} {
		if _, ok := ExtendedUsages(eku); ok {
			t.Fatal("invalid EKU accepted")
		}
	}
	a, ok := ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth})
	b, other := ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	if !ok || !other || a == 0 || a != b {
		t.Fatal("EKUs not normalized")
	}
	r, p = validRequest()
	r.Scope.Subject.Extended = a
	p.Scope = r.Scope
	check(t, r, p, Issue)
	r.Scope.Subject.Extended = 1
	p.Scope = r.Scope
	check(t, r, p, "")
	r, p = validRequest()
	r.Scope.Subject = Profile{Algorithm: Algorithm{Name: "ML-KEM-768"}, Usage: x509.KeyUsageKeyEncipherment}
	p.Scope = r.Scope
	check(t, r, p, "")
	asOrder(&r, &p)
	r.Proof = OrderAndKEM
	check(t, r, p, Issue)
	r.Scope.Subject.Usage |= x509.KeyUsageDigitalSignature
	p.Scope = r.Scope
	check(t, r, p, "")
	r, p = validRequest()
	r.Scope.Signer = Algorithm{Name: "ML-KEM-768"}
	p.Scope = r.Scope
	check(t, r, p, "")
}
