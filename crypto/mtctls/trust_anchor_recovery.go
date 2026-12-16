// Copyright 2026 BorealCryptosystems. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

// TrustAnchorNegotiationError reports an unsuccessful handshake for which the
// server advertised candidate trust anchors. The advertised IDs are not
// trusted merely because they appear in this error.
type TrustAnchorNegotiationError struct {
	cause     error
	available [][]byte
}

func (e *TrustAnchorNegotiationError) Error() string {
	return "tls: trust anchor negotiation failed: " + e.cause.Error()
}

func (e *TrustAnchorNegotiationError) Unwrap() error {
	return e.cause
}

// AvailableTrustAnchorIDs returns a copy of the IDs advertised by the server.
func (e *TrustAnchorNegotiationError) AvailableTrustAnchorIDs() [][]byte {
	return cloneTrustAnchorIDs(e.available)
}

// recoveryTrustAnchorID selects the server's first available anchor that is
// independently trusted and was not already requested on this attempt.
func recoveryTrustAnchorID(available, trusted, requested [][]byte) []byte {
	trustedSet := make(map[string]struct{}, len(trusted))
	requestedSet := make(map[string]struct{}, len(requested))
	for _, id := range trusted {
		trustedSet[string(id)] = struct{}{}
	}
	for _, id := range requested {
		requestedSet[string(id)] = struct{}{}
	}
	for _, id := range available {
		_, isTrusted := trustedSet[string(id)]
		_, wasRequested := requestedSet[string(id)]
		if isTrusted && !wasRequested {
			return append([]byte(nil), id...)
		}
	}
	return nil
}
