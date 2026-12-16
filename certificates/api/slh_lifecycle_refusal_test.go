// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type slhNoProofAuthority struct {
	*mockAuthority
	limit     int64
	signLimit int64
}

func (*slhNoProofAuthority) SLHX509Profile() (string, bool) { return "", false }

func (authority *slhNoProofAuthority) MaxSLHRequestBytes() int64 {
	if authority.signLimit > 0 {
		return authority.signLimit
	}
	return authority.limit
}

func (authority *slhNoProofAuthority) MaxCompositeLifecycleBytes() int64 {
	return authority.limit
}

func testSLHLifecycleProbeToken(t *testing.T) string {
	t.Helper()
	protected, err := json.Marshal(map[string]any{
		"alg":         "SLH-DSA-SHA2-128s",
		"x5cInsecure": []string{"invalid certificate"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(protected) + ".e30.AA"
}

func TestSLHLegacyBearerRefusedWithinConfiguredCycleLimit(t *testing.T) {
	const limit = 512
	token := testSLHLifecycleProbeToken(t)
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		body    string
	}{
		{"renew exact", Renew, `{"pad":"` + strings.Repeat("x", limit-10) + `"}`},
		{"renew over", Renew, `{"pad":"` + strings.Repeat("x", limit-9) + `"}`},
		{"renew empty", Renew, ""},
		{"renew whitespace", Renew, " \n\t"},
		{"rekey empty", Rekey, ""},
		{"renew body token collision", Renew, `{"token":"other"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			mockMustAuthority(t, &slhNoProofAuthority{
				mockAuthority: &mockAuthority{},
				limit:         limit,
				signLimit:     32,
			})
			request := httptest.NewRequest(http.MethodPost,
				"https://example.invalid/renew", strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			test.handler(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("legacy Bearer status=%d", response.Code)
			}
		})
	}
}

type slhCountedBody struct {
	reader io.Reader
	reads  int
}

func (body *slhCountedBody) Read(data []byte) (int, error) {
	body.reads++
	return body.reader.Read(data)
}

func TestSLHAnonymousLegacyBodyRefusedWithoutRead(t *testing.T) {
	token := testSLHLifecycleProbeToken(t)
	for _, handler := range []struct {
		name string
		run  http.HandlerFunc
	}{
		{"renew", Renew},
		{"rekey", Rekey},
	} {
		t.Run(handler.name, func(t *testing.T) {
			mockMustAuthority(t, &slhNoProofAuthority{
				mockAuthority: &mockAuthority{},
				limit:         192 << 20,
			})
			body := &slhCountedBody{reader: strings.NewReader(
				`{"pad":"` + strings.Repeat("x", 2<<20) + `","token":"` + token + `"}`)}
			request := httptest.NewRequest(http.MethodPost,
				"https://example.invalid/"+handler.name, body)
			response := httptest.NewRecorder()
			handler.run(response, request)
			if response.Code != http.StatusBadRequest || body.reads != 0 {
				t.Fatalf("anonymous legacy request status=%d reads=%d",
					response.Code, body.reads)
			}
		})
	}
}
