// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/log"
)

func TestSCEPRequestFailures(t *testing.T) {
	const pki = "/enroll?operation=PKIOperation"
	for _, tc := range []struct {
		name   string
		method string
		url    string
		body   string
		code   int
	}{
		{"missing operation", "GET", "/enroll", "", 400},
		{"ambiguous operation", "GET", pki + "&operation=GetCACert", "", 400},
		{"ambiguous message", "GET", pki + "&message=YQ==&message=Yg==", "", 400},
		{"empty GET", "GET", pki, "", 400},
		{"invalid base64", "GET", pki + "&message=invalid-marker", "", 400},
		{"invalid envelope", "GET", pki + "&message=YWJj", "", 400},
		{"unknown operation", "POST", "/enroll?operation=invalid-marker", "abc", 400},
		{"wrong method for capabilities", "POST", "/enroll?operation=GetCACaps", "abc", 400},
		{"two payload sources", "POST", pki + "&message=YQ==", "abc", 400},
		{"empty POST", "POST", pki, "", 400},
		{"invalid body", "POST", pki, "invalid-marker", 400},
		{"oversize POST", "POST", pki, strings.Repeat("a", maxPayloadSize+1), 413},
		{"oversize GET", "GET", pki + "&message=" + base64.StdEncoding.EncodeToString(make([]byte, maxPayloadSize+1)), "", 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
			var logged error
			r = r.WithContext(log.WithErrorLogger(r.Context(), func(_ http.ResponseWriter, _ *http.Request, err error) { logged = err }))
			w := httptest.NewRecorder()
			if tc.method == http.MethodGet {
				Get(w, r)
			} else {
				Post(w, r)
			}
			require.Equal(t, tc.code, w.Code)
			require.Error(t, logged)
			require.NotContains(t, logged.Error(), "invalid-marker")
			want := errMalformedMessage.Error()
			if tc.code == http.StatusRequestEntityTooLarge {
				want = errPayloadTooLarge.Error()
			}
			require.Equal(t, want+"\n", w.Body.String())
		})
	}
}

func TestSCEPRequestSizeBoundary(t *testing.T) {
	for _, size := range []int{maxPayloadSize - 1, maxPayloadSize, maxPayloadSize + 1} {
		payload := bytes.Repeat([]byte{0xa5}, size)
		r := httptest.NewRequest(http.MethodPost, "/enroll?operation=PKIOperation", bytes.NewReader(payload))
		r.ContentLength = -1
		got, err := decodeRequest(r)
		if size > maxPayloadSize {
			require.ErrorIs(t, err, errPayloadTooLarge)
			require.Empty(t, got.Message)
			continue
		}
		require.NoError(t, err)
		require.True(t, bytes.Equal(got.Message, payload))
	}
}

func TestSCEPInternalErrorRedaction(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/enroll", http.NoBody)
	var logged error
	r = r.WithContext(log.WithErrorLogger(r.Context(), func(_ http.ResponseWriter, _ *http.Request, err error) { logged = err }))
	err := errors.New("private diagnostic marker")
	w := httptest.NewRecorder()
	fail(w, r, err)
	require.Equal(t, http.StatusInternalServerError, w.Code)
	require.Equal(t, "SCEP service error\n", w.Body.String())
	require.EqualError(t, logged, "SCEP service error")
}
