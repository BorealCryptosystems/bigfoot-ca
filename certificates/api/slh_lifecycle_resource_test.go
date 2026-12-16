// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

type slhRepeatByteReader byte

func (reader slhRepeatByteReader) Read(target []byte) (int, error) {
	for i := range target {
		target[i] = byte(reader)
	}
	return len(target), nil
}

func testSLHLifecycleRealHTTPResource(t *testing.T, client *http.Client,
	baseURL string,
) {
	t.Helper()
	token := testSLHLifecycleProbeToken(t)
	for _, test := range []struct {
		name   string
		path   string
		prefix string
	}{
		{"renew without proof", "/renew", `{"pad":"`},
		{"rekey without proof", "/rekey", `{"pad":"`},
		{"renew false SLH proof", "/renew", `{"token":"` + token + `","pad":"`},
		{"rekey false SLH proof", "/rekey", `{"token":"` + token + `","pad":"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			const suffix = `"}`
			limit := config.DefaultCompositeLifecycleLimitBytes
			padding := limit - int64(len(test.prefix)) - int64(len(suffix))
			if padding < 0 {
				t.Fatal("invalid resource fixture")
			}
			body := io.MultiReader(strings.NewReader(test.prefix),
				io.LimitReader(slhRepeatByteReader('x'), padding),
				strings.NewReader(suffix))
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodPost,
				baseURL+test.path, body)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			var before runtime.MemStats
			var after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			data, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			closeErr := response.Body.Close()
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			if readErr != nil || closeErr != nil {
				t.Fatalf("response read=%v close=%v", readErr, closeErr)
			}
			if response.StatusCode < http.StatusBadRequest ||
				response.StatusCode >= http.StatusInternalServerError {
				t.Fatalf("unauthenticated request status %d: %s",
					response.StatusCode, data)
			}
			if !strings.Contains(test.name, "false") &&
				!strings.Contains(string(data), "missing client certificate") {
				t.Fatalf("inherited no-proof refusal changed: %s", data)
			}
			t.Logf("body_bytes=%d status=%d wall=%s allocated=%d go_sys_after=%d",
				limit, response.StatusCode, elapsed,
				after.TotalAlloc-before.TotalAlloc, after.Sys)
		})
	}
}
