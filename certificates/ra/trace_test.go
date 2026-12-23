// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/middleware/requestid"
	"github.com/stretchr/testify/require"
)

// Exercise the production logger, correlation middleware and RA rejection
// path. Markers are generated for each request and never printed on failure.
func TestRAProtectedTraceHeaders(t *testing.T) {
	for _, format := range []string{"text", "json", "common", "audit-txt", "audit-json"} {
		t.Run(format, func(t *testing.T) {
			for _, name := range []string{"aUtHoRiZaTiOn", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-API-Key", IDHeader, DigestHeader, ProvisionerHeader} {
				cfg, err := json.Marshal(map[string]string{"format": format, "traceHeader": name})
				require.NoError(t, err)
				logger, err := logging.New("ca", cfg)
				require.NoError(t, err)
				var buf bytes.Buffer
				logger.SetOutput(&buf)
				service := &Service{slots: make(chan struct{}, 1)}
				for _, dedicated := range []bool{false, true} {
					for _, present := range []bool{false, true} {
						buf.Reset()
						marker := randomID()
						value := ""
						if present {
							value = "Bearer " + marker
						}
						path := "/version"
						if dedicated {
							path = SignPath
						}
						req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(marker))
						if present {
							req.Header.Set(name, value)
						}
						if dedicated {
							req.Header.Set("X-Request-Id", marker)
						}
						w := httptest.NewRecorder()
						called := false
						next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							called = true
							require.True(t, r.Header.Get(name) == value, "protected input changed")
							id, ok := requestid.FromContext(r.Context())
							require.True(t, ok && id != "" && !strings.Contains(id, marker))
							if dedicated {
								service.ServeHTTP(w, r)
								return
							}
							w.WriteHeader(http.StatusOK)
						})
						handler := requestid.New(logger.GetTraceHeader()).Middleware(logger.Middleware(next))
						service.Guard(handler).ServeHTTP(w, req)
						require.True(t, called)
						if dedicated {
							require.Equal(t, 403, w.Code)
						} else {
							require.Equal(t, 200, w.Code)
						}
						require.NotEmpty(t, w.Header().Get("X-Request-Id"))
						require.NotZero(t, buf.Len())
						var headers bytes.Buffer
						require.NoError(t, w.Header().Write(&headers))
						for _, out := range [][]byte{headers.Bytes(), buf.Bytes(), w.Body.Bytes()} {
							require.False(t, bytes.Contains(out, []byte(marker)), "request marker disclosed")
						}
					}
				}
			}
		})
	}
}
