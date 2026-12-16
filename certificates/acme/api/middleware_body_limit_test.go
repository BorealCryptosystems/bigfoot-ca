package api

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type trackedBody struct {
	read bool
}

func (b *trackedBody) Read([]byte) (int, error) {
	b.read = true
	return 0, io.EOF
}

func (*trackedBody) Close() error { return nil }

func TestParseJWSRejectsMissingAuthorityBeforeReading(t *testing.T) {
	body := &trackedBody{}
	request := httptest.NewRequest(http.MethodPost, "/acme/acme/new-order", nil)
	request.Body = body
	response := httptest.NewRecorder()
	called := false
	parseJWS(func(http.ResponseWriter, *http.Request) {
		called = true
	})(response, request)
	if response.Code != http.StatusInternalServerError || body.read || called {
		t.Fatalf("missing authority: status=%d body-read=%t next-called=%t",
			response.Code, body.read, called)
	}
}

func TestReadJWSBodyLimit(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/acme/acme/new-order", strings.NewReader("12345"))
	response := httptest.NewRecorder()
	_, err := readJWSBody(response, request, 4)
	var tooLarge *http.MaxBytesError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("oversized JWS body: error = %v, want MaxBytesError", err)
	}

	request = httptest.NewRequest(http.MethodPost, "/acme/acme/new-order", strings.NewReader("1234"))
	response = httptest.NewRecorder()
	body, err := readJWSBody(response, request, 4)
	if err != nil || string(body) != "1234" {
		t.Fatalf("body at limit: body=%q error=%v", body, err)
	}
}
