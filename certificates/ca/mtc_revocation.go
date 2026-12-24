// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import "context"

// MatchesCompletedRelative requires a running issuer but does not depend on
// the optional renew/rekey validator or its mutable trust cache.
func (g *mtcIssuerGate) MatchesCompletedRelative(ctx context.Context,
	requestID [32]byte, standalone, relative []byte,
) (bool, error) {
	if !g.available() {
		return false, errMTCUnavailable
	}
	return g.issuer.MatchesCompletedRelative(ctx, requestID, standalone, relative)
}
