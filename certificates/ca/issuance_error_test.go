// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// These are decoder unit tests: no server or issuance component is simulated.
func TestReadIssuanceErrorReference(t *testing.T) {
	const id = "d7a6fa32-b2f4-4408-923c-e901d8123a94"
	response := &http.Response{
		StatusCode: http.StatusServiceUnavailable,
		Header: http.Header{
			"X-Request-Id": []string{"diagnostic-reference"},
		},
		Body: io.NopCloser(strings.NewReader(`{"status":503,"message":"Issuance outcome requires reconciliation. Do not resubmit.","issuanceId":"` + id + `"}`)),
	}
	err := readError(response)
	require.Error(t, err)
	require.Contains(t, err.Error(), id)
	require.Contains(t, err.Error(), "Do not resubmit")
	var apiErr *errs.Error
	require.True(t, errors.As(err, &apiErr))
	require.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode())
	require.Equal(t, "diagnostic-reference", apiErr.RequestID)
	var outcome *IssuanceError
	require.ErrorAs(t, err, &outcome)
	require.Equal(t, id, outcome.IssuanceID)
	require.Equal(t, http.StatusServiceUnavailable, outcome.StatusCode())
	var friendly interface {
		error
		Message() string
	}
	require.ErrorAs(t, err, &friendly)
	require.Same(t, outcome, friendly)
	require.Contains(t, friendly.Message(), id)
	require.Contains(t, friendly.Message(), "Do not resubmit")
}

func TestReadOrdinaryCAError(t *testing.T) {
	response := &http.Response{
		StatusCode: http.StatusForbidden,
		Body:       io.NopCloser(strings.NewReader(`{"status":403,"message":"issuer assignment refused"}`)),
	}
	err := readError(response)
	apiErr, ok := err.(*errs.Error)
	require.True(t, ok)
	require.Equal(t, http.StatusForbidden, apiErr.StatusCode())
	require.Equal(t, "issuer assignment refused", apiErr.Error())
	require.Equal(t, "issuer assignment refused", apiErr.Message())
}

func TestReadIncompleteCAError(t *testing.T) {
	for _, body := range []string{
		`{}`,
		`{"status":403}`,
		`{"status":403,"message":" "}`,
		`{"status":0,"message":"untrusted body message"}`,
		`{"status":503,"message":"untrusted body message"}`,
	} {
		t.Run(body, func(t *testing.T) {
			response := &http.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"X-Request-Id": []string{"diagnostic-reference"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}
			err := readError(response)
			var status *errs.Error
			require.ErrorAs(t, err, &status)
			require.Equal(t, http.StatusForbidden, status.StatusCode())
			require.Equal(t, "diagnostic-reference", status.RequestID)
			require.Contains(t, err.Error(), "HTTP 403 (Forbidden)")
			require.Contains(t, status.Message(), "HTTP 403 (Forbidden)")
			require.NotContains(t, err.Error(), "untrusted body message")
			var outcome *IssuanceError
			require.False(t, errors.As(err, &outcome))
		})
	}
}

func TestReadIssuanceErrorRejectsAmbiguity(t *testing.T) {
	const reference = `"issuanceId":"d7a6fa32-b2f4-4408-923c-e901d8123a94"`
	cases := []struct {
		name   string
		body   string
		status int
	}{
		{"duplicate reference", `{"status":503,` + reference + `,` + reference + `}`, 503},
		{"case alias", `{"status":503,"IssuanceId":"d7a6fa32-b2f4-4408-923c-e901d8123a94"}`, 503},
		{"escaped duplicate", `{"status":503,` + reference + `,"issuance\u0049d":null}`, 503},
		{"duplicate status", `{"status":503,"status":503,` + reference + `}`, 503},
		{"duplicate message", `{"status":503,"message":"one","message":"two",` + reference + `}`, 503},
		{"wrong HTTP status", `{"status":503,` + reference + `}`, 403},
		{"wrong body status", `{"status":403,` + reference + `}`, 503},
		{"missing status", `{` + reference + `}`, 503},
		{"null reference", `{"status":503,"issuanceId":null}`, 503},
		{"empty reference", `{"status":503,"issuanceId":""}`, 503},
		{"zero reference", `{"status":503,"issuanceId":"00000000-0000-0000-0000-000000000000"}`, 503},
		{"uppercase reference", `{"status":503,"issuanceId":"D7A6FA32-B2F4-4408-923C-E901D8123A94"}`, 503},
		{"compact reference", `{"status":503,"issuanceId":"d7a6fa32b2f44408923ce901d8123a94"}`, 503},
		{"non-string reference", `{"status":503,"issuanceId":7}`, 503},
		{"trailing document", `{"status":503,` + reference + `} {}`, 503},
		{"null object", `null`, 503},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := readError(&http.Response{
				StatusCode: tc.status,
				Body:       io.NopCloser(strings.NewReader(tc.body)),
			})
			require.Error(t, err)
			var outcome *IssuanceError
			require.False(t, errors.As(err, &outcome))
			require.NotEmpty(t, err.Error())
			require.NotContains(t, err.Error(), "d7a6fa32")
		})
	}
}

func TestReadIssuanceErrorAllowsAdditionalFields(t *testing.T) {
	err := readError(&http.Response{
		StatusCode: http.StatusServiceUnavailable,
		Body: io.NopCloser(strings.NewReader(`{"status":503,"message":"delivery unavailable",` +
			`"details":{"future":"value"},"issuanceId":"d7a6fa32-b2f4-4408-923c-e901d8123a94"}`)),
	})
	var outcome *IssuanceError
	require.ErrorAs(t, err, &outcome)
	require.Contains(t, err.Error(), "delivery unavailable")
	require.Contains(t, err.Error(), "Do not resubmit")
	require.NotContains(t, err.Error(), "future")
}
