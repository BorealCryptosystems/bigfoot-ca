// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// This unit test exercises only response formatting; no PKI service is replaced.
func TestRoutedErrorResponse(t *testing.T) {
	id := uuid.New()
	for _, tc := range []struct {
		name   string
		id     uuid.UUID
		err    error
		status int
	}{
		{name: "unbound", err: authority.ErrRevisionRequired, status: http.StatusForbidden},
		{name: "wrapped unbound", err: fmt.Errorf("private-context: %w", authority.ErrRevisionRequired), status: http.StatusForbidden},
		{name: "reserved", id: id, err: authority.ErrRevisionRequired, status: http.StatusServiceUnavailable},
		{name: "ordinary", err: errs.Unauthorized("authorization required"), status: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/sign", nil)
			writeRoutedError(response, request, tc.id, tc.err)
			require.Equal(t, tc.status, response.Code)
			var body struct {
				Status     int    `json:"status"`
				Message    string `json:"message"`
				IssuanceID string `json:"issuanceId"`
			}
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
			require.Equal(t, tc.status, body.Status)
			require.NotEmpty(t, body.Message)
			require.NotContains(t, response.Body.String(), "private-context")
			if tc.id == uuid.Nil {
				require.Empty(t, body.IssuanceID)
			} else {
				require.Equal(t, tc.id.String(), body.IssuanceID)
				require.Contains(t, body.Message, "Do not resubmit")
			}
		})
	}
}
