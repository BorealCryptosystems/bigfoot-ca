// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/x509"
	"errors"
	"time"
)

// VerificationTimeWindow returns the validity intersection of a leaf and an
// actually validated PKIX path, including its root. Direct-key mode has only
// the leaf's bounds. For lifecycle use, allowExpiredLeaf omits only leaf expiry.
// A zero end means no expiry bound in that direct-key lifecycle case.
//
// This is an SDK integration helper, not certificate authentication: callers
// must first verify the MTC proof, identity, purpose and revocation under the
// same policy. The result lets a conditional store decision retain the path's
// time bounds after that verification, including while waiting for a lock.
// It does not grant trust to the parsed leaf supplied by its caller.
func VerificationTimeWindow(leaf *x509.Certificate, trust Trust, allowExpiredLeaf bool) (start, end time.Time, err error) {
	if leaf == nil || trust.Now.IsZero() || leaf.NotBefore.IsZero() || !leaf.NotBefore.Before(leaf.NotAfter) ||
		trust.Mode != TrustDirectKey && trust.Mode != TrustPKIX {
		return start, end, errors.New("MTC verification validity window is unavailable")
	}
	start = leaf.NotBefore
	if !allowExpiredLeaf {
		end = leaf.NotAfter
	}
	if trust.Mode == TrustPKIX {
		if trust.Roots == nil || trust.CAPublic == nil {
			return time.Time{}, time.Time{}, errors.New("MTC verification path requires explicit trust roots and CA key")
		}
		chain := validatedCAPath(leaf, trust, allowExpiredLeaf)
		if len(chain) == 0 {
			return time.Time{}, time.Time{}, errors.New("MTC verification path is not current")
		}
		for _, issuer := range chain {
			if issuer.NotBefore.After(start) {
				start = issuer.NotBefore
			}
			if end.IsZero() || issuer.NotAfter.Before(end) {
				end = issuer.NotAfter
			}
		}
	}
	if trust.Now.Before(start) || !end.IsZero() && !trust.Now.Before(end) {
		return time.Time{}, time.Time{}, errors.New("MTC verification validity window is not current")
	}
	return start, end, nil
}
