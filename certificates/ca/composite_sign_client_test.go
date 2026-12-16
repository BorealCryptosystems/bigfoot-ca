package ca

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
)

func TestSignCompositeWithLimit(t *testing.T) {
	tests := []struct {
		name     string
		response string
		limit    int64
		status   int
		chunked  bool
		wantErr  string
	}{
		{name: "at limit", response: `{"certChain":[]}`, limit: int64(len(`{"certChain":[]}`))},
		{name: "content length over limit", response: `{"certChain":[]}`, limit: 8, wantErr: "exceeds"},
		{name: "chunked over limit", response: `{"certChain":[]}`, limit: 8, chunked: true, wantErr: "exceeds"},
		{name: "malformed response", response: `{`, limit: 8, wantErr: "decode"},
		{name: "second object", response: `{} {}`, limit: 8, wantErr: "decode"},
		{name: "invalid limit", response: `{}`, limit: 0, wantErr: "positive"},
		{name: "oversized error response", response: `{"status":500,"detail":"large"}`, limit: 8, status: 500, wantErr: "exceeds"},
		{name: "chunked oversized error response", response: `{"status":500,"detail":"large"}`, limit: 8, status: 500, chunked: true, wantErr: "exceeds"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/sign" || r.Method != http.MethodPost {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Errorf("read request: %v", err)
				}
				if test.chunked {
					w.Header().Set("Transfer-Encoding", "chunked")
				}
				if test.status != 0 {
					w.WriteHeader(test.status)
				}
				_, _ = io.WriteString(w, test.response)
			}))
			defer server.Close()
			client, err := NewClient(server.URL, WithTransport(http.DefaultTransport))
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.SignCompositeWithLimit(context.Background(), &api.SignRequest{}, test.limit)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) || got != nil {
					t.Fatalf("got response %v, error %v; want %q", got, err, test.wantErr)
				}
				return
			}
			if err != nil || got == nil {
				t.Fatalf("got response %v, error %v", got, err)
			}
		})
	}
}
