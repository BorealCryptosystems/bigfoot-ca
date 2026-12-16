package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
)

func TestLogOTTRespectsAuditFormat(t *testing.T) {
	const token = "test-only-ott-marker"
	for _, tt := range []struct {
		format string
		audit  bool
	}{
		{format: "text"},
		{format: "json"},
		{format: "audit-txt", audit: true},
		{format: "audit-json", audit: true},
	} {
		t.Run(tt.format, func(t *testing.T) {
			config, err := json.Marshal(map[string]string{"format": tt.format})
			if err != nil {
				t.Fatal(err)
			}
			logger, err := logging.New("ca", config)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			logger.SetOutput(&output)
			handler := logger.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				logOtt(w, token)
				w.WriteHeader(http.StatusCreated)
			}))
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/sign", http.NoBody))
			if got := strings.Contains(output.String(), token); got != tt.audit {
				t.Errorf("OTT in HTTP log = %t, want %t", got, tt.audit)
			}
		})
	}
}
