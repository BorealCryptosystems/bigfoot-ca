// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import (
	"math"
	"time"
)

// ValidRow checks a resolved policy before admission. maxText bounds each
// operator-supplied field in bytes. Evaluation still checks the actual
// principal, operation, issuer state and time at the point of use.
func (p Policy) ValidRow(at time.Time, maxText int) bool {
	s := p.Scope
	text := func(v string) bool { return len(v) <= maxText && identifier(v) }
	if !validTime(at) || !text(s.Provisioner) || !text(s.Population) ||
		s.Generation == [16]byte{} || !s.Signer.ValidSigner() ||
		p.GraceSeconds < 0 || p.MaxGraceSeconds < p.GraceSeconds ||
		p.MaxGraceSeconds > math.MaxInt64/int64(time.Second) ||
		p.AllowOverlap && s.Protocol != ACME {
		return false
	}
	for _, row := range [...]Rights{p.Global, p.Provisioner, p.Population, p.Issuer} {
		if row.Issue > Deny || row.Renew > Deny || row.Rekey > Deny ||
			row.Revoke > Deny || row.PublishCRL > Deny {
			return false
		}
	}
	var status Status
	switch s.Protocol {
	case Publisher:
		if s.Subject != (Profile{}) || p.CertificateSigning != 0 || p.GraceSeconds != 0 || p.MaxGraceSeconds != 0 {
			return false
		}
		status = p.CRLSigning
	case Native, ACME:
		if !s.Subject.valid() || p.CRLSigning != 0 {
			return false
		}
		status = p.CertificateSigning
	default:
		return false
	}
	if status != ByException {
		// An absent signing status confers no signing right. Historical
		// revocation grants need no permission to sign a certificate.
		return p.Exception == nil && len(p.Exceptions) == 0 && (status == 0 || status == Permitted || status == Forbidden)
	}
	if p.Exception != nil && len(p.Exceptions) != 0 || len(p.Exceptions) > 3 {
		return false
	}
	grants := p.ExceptionGrants()
	if len(grants) == 0 {
		return false
	}
	seen := make(map[Operation]bool, len(grants))
	for _, e := range grants {
		instant := at
		if p.Exception == nil && !e.EndsAt.IsZero() && !at.Before(e.EndsAt) {
			// Keep an expired operation visible without disabling the others.
			// Evaluate still checks the actual time immediately before use.
			instant = e.EndsAt.Add(-time.Nanosecond)
		}
		if seen[e.Operation] || !text(e.Owner) || !text(e.Reason) || !text(e.RiskReference) ||
			!e.valid(s, e.Operation, instant) || !p.allows(e.Operation, Active) {
			return false
		}
		seen[e.Operation] = true
		if s.Protocol == Publisher {
			if e.Operation != PublishCRL {
				return false
			}
		} else if e.Operation != Issue && e.Operation != Renew && e.Operation != Rekey {
			return false
		}
	}
	return true
}
