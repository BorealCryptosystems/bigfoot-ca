package logging

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

type ottFieldHook struct {
	seen bool
}

func (h *ottFieldHook) Levels() []logrus.Level {
	return logrus.AllLevels
}

func (h *ottFieldHook) Fire(entry *logrus.Entry) error {
	_, h.seen = entry.Data["ott"]
	return nil
}

func TestLoggerFormatsControlOTT(t *testing.T) {
	const token = "test-only-ott-marker"
	tests := []struct {
		format string
		audit  bool
	}{
		{format: ""},
		{format: "text"},
		{format: "json"},
		{format: "common"},
		{format: "audit-txt", audit: true},
		{format: "audit-json", audit: true},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			config, err := json.Marshal(loggerConfig{Format: tt.format})
			if err != nil {
				t.Fatal(err)
			}
			logger, err := New("ca", config)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			logger.SetOutput(&output)
			hook := new(ottFieldHook)
			logger.AddHook(hook)
			handler := logger.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.(ResponseLogger).WithFields(map[string]any{"ott": token})
				w.WriteHeader(http.StatusCreated)
			}))
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/sign", http.NoBody))
			if hook.seen != tt.audit {
				t.Errorf("OTT in log hook = %t, want %t", hook.seen, tt.audit)
			}
			if got := strings.Contains(output.String(), token); got != tt.audit {
				t.Errorf("OTT in output = %t, want %t", got, tt.audit)
			}
			if !strings.Contains(output.String(), "/sign") {
				t.Error("request path missing from output")
			}
			if tt.format == "json" || tt.format == "audit-json" {
				var record map[string]any
				if err := json.Unmarshal(output.Bytes(), &record); err != nil {
					t.Fatal(err)
				}
				if got, ok := record["ott"]; ok != tt.audit || (tt.audit && got != token) {
					t.Errorf("JSON OTT field = %v, present = %t", got, ok)
				}
			}
		})
	}
}

func TestOrdinaryLoggerFiltersDirectOTT(t *testing.T) {
	const token = "test-only-ott-marker"
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			config, err := json.Marshal(loggerConfig{Format: format})
			if err != nil {
				t.Fatal(err)
			}
			logger, err := New("ca", config)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			logger.SetOutput(&output)
			logger.WithFields(logrus.Fields{"ott": token, "event": "ready"}).Info("ready")
			if strings.Contains(output.String(), token) || strings.Contains(output.String(), "ott=") || strings.Contains(output.String(), `"ott"`) {
				t.Error("ordinary output includes OTT field")
			}
			if !strings.Contains(output.String(), "ready") {
				t.Error("ordinary output lost nonsecret fields")
			}
		})
	}
}

func TestLoggerRejectsUnknownAuditFormat(t *testing.T) {
	if _, err := New("ca", json.RawMessage(`{"format":"audit"}`)); err == nil {
		t.Fatal("unknown audit format accepted")
	}
}
