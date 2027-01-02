// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Evaluate checks one revision. Use EvaluateBoth when an earlier policy was
// reserved. Repeat with fresh, ordered facts at the point of commitment.
func Evaluate(r Request, p Policy) Result {
	return evaluate(r, p, PopulationDecision{})
}

func evaluate(r Request, p Policy, migration PopulationDecision) Result {
	if !r.Authorized || !validTime(r.Now) || !identifier(r.Scope.Provisioner) || !identifier(r.Scope.Population) ||
		r.Scope.Generation == [16]byte{} || r.Scope != p.Scope {
		return Result{Reason: "scope_denied"}
	}
	if r.Intent == Revoke {
		return recordRevocation(r, p)
	}
	if !r.Scope.Signer.signing() {
		return Result{Reason: "unknown_signer"}
	}
	switch r.State {
	case Active, Restricted, RevocationOnly:
	default:
		return Result{Reason: "issuer_inactive"}
	}
	op, reason := classify(r, p, migration)
	if reason != "" {
		return Result{Reason: reason}
	}
	if !p.allows(op, r.State) {
		return Result{Reason: "operation_denied"}
	}
	if r.SignerKey != Clear || !r.SigningReady {
		return Result{Reason: "signer_unavailable"}
	}
	status := p.CertificateSigning
	if op == PublishCRL {
		status = p.CRLSigning
	} else {
		if r.State == RevocationOnly || !r.LeafReady {
			return Result{Reason: "issuance_suspended"}
		}
		if r.Key != Clear {
			return Result{Reason: "subject_key_denied"}
		}
	}
	switch status {
	case Permitted:
		return Result{Operation: op}
	case ByException:
		if exception := p.exceptionForOperation(op); exception.valid(r.Scope, op, r.Now) {
			return Result{Operation: op, ReviewDue: !r.Now.Before(exception.ReviewAt)}
		}
		return Result{Reason: "exception_required"}
	default:
		return Result{Reason: "signature_denied"}
	}
}

// Recording a revocation neither uses nor reactivates a signer. Resolve the
// original object and require an exact match before this check. The historical
// algorithms can have left the current catalog, but cannot be absent.
func recordRevocation(r Request, p Policy) Result {
	switch r.State {
	case Prepared, Active, Restricted, RevocationOnly, Retired:
	default:
		return Result{Reason: "issuer_inactive"}
	}
	if !identifier(r.Scope.Signer.Name) || !identifier(r.Scope.Subject.Algorithm.Name) {
		return Result{Reason: "scope_denied"}
	}
	switch r.Scope.Protocol {
	case Native:
		if r.Account != "" {
			return Result{Reason: "protocol_denied"}
		}
	case ACME:
		// Certificate-key authorization need not use an ACME account.
		if r.Account != "" && !identifier(r.Account) {
			return Result{Reason: "protocol_denied"}
		}
	default:
		return Result{Reason: "protocol_denied"}
	}
	if r.Previous != nil || r.Proof != AuthorizedRevocation {
		return Result{Reason: "revocation_proof_required"}
	}
	if !p.allows(Revoke, r.State) {
		return Result{Reason: "operation_denied"}
	}
	return Result{Operation: Revoke}
}

// EvaluateBoth applies the initial and current rules to the same final facts.
// A changed default never redirects the authenticated generation.
func EvaluateBoth(r Request, initial, current Policy) Result {
	starting := Evaluate(r, initial)
	if !starting.Allowed() {
		return starting
	}
	final := Evaluate(r, current)
	if final.Allowed() {
		final.ReviewDue = final.ReviewDue || starting.ReviewDue
	}
	return final
}

func (e *Exception) valid(scope Scope, op Operation, now time.Time) bool {
	return e != nil && e.Approved && e.Scope == scope && e.Operation == op &&
		identifier(e.Owner) && identifier(e.Reason) && identifier(e.RiskReference) &&
		validTime(e.ReviewAt) && e.ReviewAt.Location() == time.UTC &&
		(e.EndsAt.IsZero() || validTime(e.EndsAt) && e.EndsAt.Location() == time.UTC && now.Before(e.EndsAt))
}

func identifier(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) == -1
}

func validTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

func (p Policy) allows(op Operation, state IssuerState) bool {
	if state == Restricted && op != Revoke && p.Issuer.get(op) != Allow {
		return false
	}
	allowed := false
	for _, row := range [...]Rights{p.Global, p.Provisioner, p.Population, p.Issuer} {
		switch row.get(op) {
		case Allow:
			allowed = true
		case Inherit:
		default:
			return false
		}
	}
	return allowed
}

func (r Rights) get(op Operation) Permission {
	switch op {
	case Issue:
		return r.Issue
	case Renew:
		return r.Renew
	case Rekey:
		return r.Rekey
	case Revoke:
		return r.Revoke
	case PublishCRL:
		return r.PublishCRL
	default:
		return Deny
	}
}

func classify(r Request, p Policy, migration PopulationDecision) (Operation, string) {
	if r.Scope.Protocol == Publisher {
		if r.Proof != AuthorizedPublication || r.Intent != PublishCRL || r.Account != "" ||
			r.Previous != nil || r.Scope.Subject != (Profile{}) || r.Key != 0 {
			return "", "publication_proof_required"
		}
		return PublishCRL, ""
	}
	if !r.Scope.Subject.valid() {
		return "", "invalid_subject"
	}
	if r.Scope.Protocol != ACME && r.Scope.Protocol != Native || r.Scope.Protocol == Native && r.Account != "" {
		return "", "protocol_denied"
	}
	if r.Scope.Protocol == ACME {
		if r.Intent != "" || !identifier(r.Account) {
			return "", "order_required"
		}
		required := OrderAndCSR
		if r.Scope.Subject.Algorithm.kem() {
			required = OrderAndKEM
		}
		if r.Proof != required {
			return "", "order_proof_required"
		}
		if r.Previous == nil {
			return Issue, ""
		}
		return replacement(r, p, migration)
	}
	if r.Scope.Subject.Algorithm.kem() {
		return "", "order_proof_required"
	}
	switch r.Intent {
	case Issue:
		if r.Proof != SignedRequest || r.Previous != nil {
			return "", "issuance_proof_required"
		}
		return Issue, ""
	case Renew:
		if r.Proof != Holder {
			return "", "holder_required"
		}
	case Rekey:
		if r.Proof != HolderAndNewKey {
			return "", "new_key_proof_required"
		}
	default:
		return "", "operation_denied"
	}
	return replacement(r, p, migration)
}

func replacement(r Request, p Policy, migration PopulationDecision) (Operation, string) {
	old := r.Previous
	if old == nil || old.Provisioner != r.Scope.Provisioner || old.Account != r.Account ||
		old.Generation == [16]byte{} || !old.Subject.valid() || old.Status != Current && old.Status != Revoked {
		return "", "invalid_predecessor"
	}
	if r.Scope.Protocol == ACME {
		if old.Link != Exact && !(old.Link == Overlap && p.AllowOverlap) {
			return "", "invalid_predecessor"
		}
	} else if old.Link != NativeLink {
		return "", "invalid_predecessor"
	}
	// Native operations rely on the holder's credential. An ACME account
	// can independently authorize a replacement with other, healthy material.
	if (r.Scope.Protocol == Native || old.Relation == SameKey) && old.Key != Clear {
		return "", "predecessor_key_denied"
	}
	if !old.inWindow(r.Now, p) {
		return "", "outside_window"
	}
	switch old.Relation {
	case SameKey, NewKey:
	case SharedComponent:
		if !old.Subject.Algorithm.composite() && !r.Scope.Subject.Algorithm.composite() {
			return "", "invalid_key_relation"
		}
	default:
		return "", "invalid_key_relation"
	}
	if old.Status == Revoked && (r.Scope.Protocol != ACME || old.Relation == SameKey) {
		return "", "revoked_predecessor"
	}
	if old.Status == Revoked || old.Generation != r.Scope.Generation || old.Subject != r.Scope.Subject {
		if r.Scope.Protocol == ACME {
			return Issue, ""
		}
		// A native transition changes only the explicitly selected issuer
		// or (for a rekey) algorithm. It cannot alter usages or waive any
		// predecessor, key relation, proof or base policy checks.
		if !migration.Allowed() || migration.PolicyVersion == 0 ||
			migration.Operation != r.Intent || migration.Generation != r.Scope.Generation ||
			old.Subject.Usage != r.Scope.Subject.Usage || old.Subject.Extended != r.Scope.Subject.Extended ||
			r.Intent == Renew && old.Subject.Algorithm != r.Scope.Subject.Algorithm {
			return "", "explicit_issue_required"
		}
	}
	if old.Relation == SharedComponent {
		return "", "partial_rekey"
	}
	op := Renew
	if old.Relation == NewKey {
		op = Rekey
	}
	if r.Scope.Protocol == Native && r.Intent != op {
		return "", "key_change_mismatch"
	}
	return op, ""
}

func (old *Predecessor) inWindow(now time.Time, p Policy) bool {
	if !validTime(old.NotBefore) || !validTime(old.NotAfter) || old.NotBefore.After(old.NotAfter) ||
		now.Before(old.NotBefore) || p.GraceSeconds < 0 || p.GraceSeconds > p.MaxGraceSeconds {
		return false
	}
	// Do not convert untrusted whole seconds to time.Duration. Bound the
	// addition by the last representable X.509 GeneralizedTime year.
	last := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()
	if p.GraceSeconds > last-old.NotAfter.Unix() {
		return false
	}
	deadline := time.Unix(old.NotAfter.Unix()+p.GraceSeconds, int64(old.NotAfter.Nanosecond()))
	return !now.After(deadline)
}
