//go:build go1.27

package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

type interruptedBody struct{}

func (interruptedBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (interruptedBody) Close() error             { return nil }

func TestParseJWSCompositeBodyLimitAndReadError(t *testing.T) {
	validJWS := `{"payload":"","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}`
	limit := int64(len(validJWS))
	ca, err := authority.NewEmbedded(
		authority.WithConfig(&config.Config{
			Root:             []string{"unused"},
			IntermediateCert: "unused",
			IntermediateKey:  "unused",
			AuthorityConfig: &config.AuthConfig{
				X509Profile:                  "id-MLDSA44-Ed25519-SHA512",
				CompositeLifecycleLimitBytes: &limit,
			},
		}),
		authority.WithSkipInit(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, selected := ca.CompositeX509Profile(); !selected || ca.MaxCompositeLifecycleBytes() != limit {
		t.Fatal("test authority did not select configured composite profile and body limit")
	}
	for _, scenario := range []struct {
		name       string
		body       io.ReadCloser
		wantStatus int
		wantCalled bool
		wantType   string
	}{
		{
			name:       "at configured limit",
			body:       io.NopCloser(strings.NewReader(validJWS)),
			wantStatus: http.StatusOK,
			wantCalled: true,
		},
		{
			name:       "above configured limit",
			body:       io.NopCloser(strings.NewReader(validJWS + " ")),
			wantStatus: http.StatusBadRequest,
			wantType:   "malformed",
		},
		{
			name:       "interrupted body",
			body:       interruptedBody{},
			wantStatus: http.StatusInternalServerError,
			wantType:   "serverInternal",
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/acme/acme/new-account", nil)
			request.Body = scenario.body
			request = request.WithContext(authority.NewContext(context.Background(), ca))
			response := httptest.NewRecorder()
			called := false
			parseJWS(func(http.ResponseWriter, *http.Request) {
				called = true
			})(response, request)
			if response.Code != scenario.wantStatus || called != scenario.wantCalled {
				t.Fatalf("status=%d called=%t, want %d/%t: %s",
					response.Code, called, scenario.wantStatus, scenario.wantCalled, response.Body.String())
			}
			if scenario.wantType != "" && !strings.Contains(response.Body.String(), scenario.wantType) {
				t.Fatalf("problem type %s absent: %s", scenario.wantType, response.Body.String())
			}
		})
	}
}
