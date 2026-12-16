// Copyright 2026 BorealCryptosystems. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"testing"
)

func TestClonePreservesTrustAnchorPolicies(t *testing.T) {
	configured := &Config{
		RequestedTrustAnchorIDs:       [][]byte{{1, 2}},
		RecoveryTrustAnchorIDs:        [][]byte{{3, 4}},
		RequestedClientTrustAnchorIDs: [][]byte{{5, 6}},
	}
	cloned := configured.Clone()
	if cloned == nil ||
		len(cloned.RequestedTrustAnchorIDs) != 1 ||
		!bytes.Equal(cloned.RequestedTrustAnchorIDs[0], configured.RequestedTrustAnchorIDs[0]) ||
		len(cloned.RecoveryTrustAnchorIDs) != 1 ||
		!bytes.Equal(cloned.RecoveryTrustAnchorIDs[0], configured.RecoveryTrustAnchorIDs[0]) ||
		len(cloned.RequestedClientTrustAnchorIDs) != 1 ||
		!bytes.Equal(cloned.RequestedClientTrustAnchorIDs[0], configured.RequestedClientTrustAnchorIDs[0]) {
		t.Fatal("TLS configuration clone lost a trust-anchor policy")
	}
}
