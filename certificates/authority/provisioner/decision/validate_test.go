// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestActivationRow(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	scope := Scope{Protocol: Native, Generation: [16]byte{1}, Provisioner: "native", Population: "all",
		Signer: Algorithm{Name: "ECDSA", Curve: "P-256"}, Subject: Profile{Algorithm: Algorithm{Name: "ML-DSA-65"}, Usage: x509.KeyUsageDigitalSignature}}
	policy := func() Policy {
		return Policy{Scope: scope, Global: Rights{Issue: Allow}, CertificateSigning: ByException,
			Exception: &Exception{Scope: scope, Operation: Issue, Approved: true, Reason: "permitted issuance", Owner: "operator",
				RiskReference: "decision", ReviewAt: now, EndsAt: now.Add(time.Hour)}}
	}
	p := policy()
	if !p.ValidRow(now, 256) || p.ValidRow(now.Add(time.Hour), 256) {
		t.Fatal("review date must be advisory, end date exclusive")
	}
	for name, edit := range map[string]func(*Policy){
		"absent":           func(p *Policy) { p.Exception = nil },
		"wrong generation": func(p *Policy) { p.Exception.Scope.Generation = [16]byte{2} },
		"no population":    func(p *Policy) { p.Scope.Population = ""; p.Exception.Scope = p.Scope },
		"wrong operation":  func(p *Policy) { p.Exception.Operation = PublishCRL },
		"approval":         func(p *Policy) { p.Exception.Approved = false },
		"owner":            func(p *Policy) { p.Exception.Owner = "" },
		"over limit":       func(p *Policy) { p.Exception.Reason = strings.Repeat("Z", 257) },
		"control":          func(p *Policy) { p.Exception.RiskReference = "ok\nno" },
		"invalid status":   func(p *Policy) { p.CertificateSigning = Status(255) },
		"rights":           func(p *Policy) { p.Issuer.Renew = Permission(255) },
		"grace":            func(p *Policy) { p.GraceSeconds = 1 },
		"denied parent":    func(p *Policy) { p.Provisioner.Issue = Deny; p.Issuer.Issue = Allow },
		"absolute":         func(p *Policy) { p.CertificateSigning = Forbidden },
		"no usage":         func(p *Policy) { p.Scope.Subject.Usage = 0; p.Exception.Scope = p.Scope },
		"no review":        func(p *Policy) { p.Exception.ReviewAt = time.Time{} },
		"local time":       func(p *Policy) { p.Exception.ReviewAt = now.In(time.FixedZone("local", 0)) },
	} {
		t.Run(name, func(t *testing.T) {
			row := policy()
			edit(&row)
			if row.ValidRow(now, 256) {
				t.Fatal("invalid exception or malformed policy accepted")
			}
		})
	}
}
