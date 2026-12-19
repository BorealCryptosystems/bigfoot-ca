package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
)

func TestLogOTTRespectsAuditFormat(t *testing.T) {
	const token = "test-only-ott-marker"
	digest := sha256.Sum256([]byte(token))
	encoded := hex.EncodeToString(digest[:])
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
			if strings.Contains(output.String(), token) {
				t.Error("raw OTT in HTTP log")
			}
			if got := strings.Contains(output.String(), encoded); got != tt.audit {
				t.Errorf("OTT digest in HTTP log = %t, want %t", got, tt.audit)
			}
		})
	}
}
