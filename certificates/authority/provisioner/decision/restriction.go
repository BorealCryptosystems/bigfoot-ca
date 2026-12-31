// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import "slices"

// RestrictSigning retains only explicitly selected certificate operations.
// Its input must be a validated active certificate row. Administration must
// validate the output again at the proposed cutover time. No restriction
// can authorize a previously denied operation or change a revocation grant.
func (p Policy) RestrictSigning(keep Rights) (Policy, bool) {
	if keep.Revoke != Inherit || keep.PublishCRL != Inherit || p.Scope.Protocol == Publisher {
		return Policy{}, false
	}
	for _, op := range [...]Operation{Issue, Renew, Rekey} {
		switch keep.get(op) {
		case Allow:
			if !p.allows(op, Active) || p.CertificateSigning != Permitted && (p.CertificateSigning != ByException || p.exceptionForOperation(op) == nil) {
				return Policy{}, false
			}
		case Deny:
		default:
			return Policy{}, false
		}
	}
	row := p.Clone()
	row.Issuer.Issue, row.Issuer.Renew, row.Issuer.Rekey = keep.Issue, keep.Renew, keep.Rekey
	if row.CertificateSigning == ByException {
		if row.Exception != nil && keep.get(row.Exception.Operation) != Allow {
			row.Exception = nil
		}
		row.Exceptions = slices.DeleteFunc(row.Exceptions, func(e Exception) bool { return keep.get(e.Operation) != Allow })
		if row.Exception == nil && len(row.Exceptions) == 0 {
			row.CertificateSigning = Forbidden
		}
	}
	return row, true
}
