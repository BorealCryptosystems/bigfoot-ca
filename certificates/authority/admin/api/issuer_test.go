// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func TestIssuerAdminCleanupOutcome(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/admin/issuer-revisions/activate", nil)
	revision := registry.Revision{Number: 3, Candidate: sha256.Sum256([]byte("local candidate"))}
	for _, test := range []struct {
		reason  error
		outcome string
	}{
		{&activatedCleanup{revision: revision}, "activated"},
		{registry.ErrStore, "unknown"},
	} {
		rec := httptest.NewRecorder()
		issuerFailure(rec, req, test.reason)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
		var out struct {
			Outcome   string
			Revision  uint64
			Candidate string
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		require.Equal(t, test.outcome, out.Outcome)
		if test.outcome == "activated" {
			require.Equal(t, revision.Number, out.Revision)
			require.Len(t, out.Candidate, 64)
		} else {
			require.Empty(t, out.Candidate)
			require.Zero(t, out.Revision)
		}
	}
}
