// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuerAdminInputValidation(t *testing.T) {
	id := uuid.NewString()
	digest := strings.Repeat("ab", 32)
	selection := IssuerRevisionRequest{Authority: id, Epoch: 1, ExpectedRevision: 1, Candidate: digest}
	require.NoError(t, selection.Validate())
	for _, bad := range []string{"", uuid.Nil.String(), strings.ToUpper(id), "../" + id, strings.ReplaceAll(id, "-", "")} {
		changed := selection
		changed.Authority = bad
		require.Error(t, changed.Validate())
	}
	for _, bad := range []uint64{0, math.MaxInt64 + 1} {
		changed := selection
		changed.Epoch = bad
		require.Error(t, changed.Validate())
		changed = selection
		changed.ExpectedRevision = bad
		require.Error(t, changed.Validate())
	}
	for _, bad := range []string{"", strings.Repeat("0", 64), strings.ToUpper(digest), "sha256:" + digest, digest[:63]} {
		changed := selection
		changed.Candidate = bad
		require.Error(t, changed.Validate())
	}
	c := &AdminClient{}
	_, err := c.GetIssuerRevisionWithContext(t.Context(), "../bad")
	require.Error(t, err)
	_, err = c.GetKeyImpactsWithContext(t.Context(), id, strings.Repeat("x", 4097))
	require.Error(t, err)
	_, err = c.GetIssuanceStatusWithContext(t.Context(), "bad")
	require.Error(t, err)
}

func TestIssuerAdminSuccessObjects(t *testing.T) {
	var revision IssuerRevisionResult
	require.NoError(t, decodeIssuerAdminSuccess([]byte(`{"revision":3,"candidate":"`+strings.Repeat("ab", 32)+`"}`), &revision))
	for _, body := range []string{
		`null`, `[]`, `{}`, `{"revision":3}`, `{"revision":null,"candidate":"x"}`,
		`{"revision":3,"revision":4,"candidate":"x"}`, `{"Revision":3,"candidate":"x"}`,
		`{"revision":3,"candidate":"x","extra":true}`, `{"revision":3,"candidate":"x"} {}`,
	} {
		require.Error(t, decodeIssuerAdminSuccess([]byte(body), &revision), body)
	}
	var page authority.ImpactPage
	require.NoError(t, decodeIssuerAdminSuccess([]byte(`{"items":null}`), &page))
	require.Empty(t, page.Items)
	var state authority.IssuanceView
	require.Error(t, decodeIssuerAdminSuccess([]byte(`{"issuanceId":"`+uuid.NewString()+`"}`), &state))
	for _, serial := range []string{"", "0", "01", "+1", "-1", "1.0", strings.Repeat("9", 49)} {
		require.False(t, issuerAdminSerial(serial), serial)
	}
	require.True(t, issuerAdminSerial("1"))
}

func TestIssuerAdminProfileWarningDecoding(t *testing.T) {
	body := `{"authority":"` + uuid.NewString() + `","epoch":1,"revision":2,"candidate":"` + strings.Repeat("ab", 32) +
		`","policySHA256":"` + strings.Repeat("cd", 32) + `","issuers":[]`
	var view authority.RevisionView
	warning := `"acmeProfileWarnings":[{"reason":"signature_profile_denied"}]`
	require.NoError(t, decodeIssuerAdminSuccess([]byte(body+","+warning+"}"), &view))
	require.Len(t, view.ACMEProfileWarnings, 1)
	require.Equal(t, "signature_profile_denied", view.ACMEProfileWarnings[0].Reason)
	for _, tail := range []string{
		warning + "," + warning,
		`"ACMEProfileWarnings":[]`,
		`"acmeProfileWarnings":"invalid"`,
		warning + `,"unknown":true`,
	} {
		require.Error(t, decodeIssuerAdminSuccess([]byte(body+","+tail+"}"), &view))
	}
}

func TestIssuerAdminContextBeforeCredentials(t *testing.T) {
	c := &AdminClient{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := c.GetIssuerRevisionWithContext(ctx, "")
	require.ErrorIs(t, err, context.Canceled)
	_, err = c.ValidateIssuerRevisionWithContext(ctx, IssuerRevisionRequest{})
	require.ErrorIs(t, err, context.Canceled)
	_, err = c.ActivateIssuerRevisionWithContext(ctx, IssuerRevisionRequest{})
	require.ErrorIs(t, err, context.Canceled)
	_, err = c.GetKeyImpactsWithContext(ctx, "", "")
	require.ErrorIs(t, err, context.Canceled)
	_, err = c.GetIssuanceStatusWithContext(ctx, "")
	require.ErrorIs(t, err, context.Canceled)
	_, err = c.GetIssuerRevisionWithContext(nil, "")
	require.Error(t, err)
}

func TestIssuerAdminErrorOutcomes(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	response := &http.Response{StatusCode: 503, Header: http.Header{"X-Request-Id": {"request-reference"}}}
	for _, body := range []string{
		`{"status":503,"message":"unavailable","outcome":"unknown"}`,
		`{"status":503,"message":"cleanup failed","outcome":"activated","revision":3,"candidate":"` + digest + `"}`,
	} {
		out, err := decodeIssuerAdminError(response, []byte(body), "issuer-revisions/activate")
		require.NoError(t, err)
		var status *IssuerAdminError
		require.ErrorAs(t, out, &status)
		require.Equal(t, 503, status.StatusCode())
		require.Equal(t, "request-reference", status.RequestID)
		require.Contains(t, out.Error(), "Do not resubmit")
		var applied *IssuerActivationCleanupError
		if errors.As(out, &applied) {
			require.EqualValues(t, 3, applied.Activated.Revision)
			require.Equal(t, digest, applied.Activated.Candidate)
			require.Equal(t, 3, applied.OperationExitStatus())
		} else {
			var unknown *IssuerAdminOutcomeUnknownError
			require.ErrorAs(t, out, &unknown)
			require.Equal(t, 4, unknown.OperationExitStatus())
		}
	}
	for _, body := range []string{
		`null`, `{}`, `{"status":503,"message":"bad","outcome":"applied"}`,
		`{"status":403,"message":"bad","outcome":"unknown"}`,
		`{"status":503,"message":"bad","outcome":"unknown","outcome":"activated"}`,
		`{"status":503,"message":"bad","Outcome":"unknown"}`,
		`{"status":503,"message":"bad","outcome":"activated","revision":0,"candidate":"` + digest + `"}`,
		`{"status":503,"message":"bad","revision":3,"candidate":"` + digest + `"}`,
		`{"status":503,"message":"bad"} {}`,
	} {
		_, err := decodeIssuerAdminError(response, []byte(body), "issuer-revisions/activate")
		require.Error(t, err, body)
	}
	response.StatusCode = 403
	refused, err := decodeIssuerAdminError(response, []byte(`{"status":403,"message":"Forbidden"}`), "issuer-revisions/activate")
	require.NoError(t, err)
	var refusal *IssuerAdminError
	require.ErrorAs(t, refused, &refusal)
	require.Equal(t, 2, refusal.OperationExitStatus())
	unknown := unknownIssuerAdminOutcome(context.Canceled)
	require.True(t, errors.Is(unknown, context.Canceled))
	require.Contains(t, unknown.Error(), "outcome=unknown")
	for _, code := range []int{408, 429, 500, 502, 503} {
		response.StatusCode = code
		for _, route := range []string{"issuer-revisions/activate"} {
			out, err := decodeIssuerAdminError(response, []byte(`{"message":"Unavailable"}`), route)
			require.NoError(t, err)
			var pending *IssuerAdminOutcomeUnknownError
			require.ErrorAs(t, out, &pending, "mutation HTTP %d without outcome", code)
		}
	}
}
