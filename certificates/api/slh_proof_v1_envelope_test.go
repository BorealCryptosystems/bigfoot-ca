// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testSLHProofV1Body(certificate, intermediates, request string) string {
	return fmt.Sprintf(`{"version":1,"proof":"abc.def.ghi","certificate":%s,`+
		`"intermediates":%s,"request":%s}`,
		certificate, intermediates, request)
}

func TestSLHProofV1EnvelopeRetainsExactRequest(t *testing.T) {
	certificate := base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	body := testSLHProofV1Body(fmt.Sprintf("%q", certificate),
		`[]`, `{ "csr" : "one" }`)
	request := httptest.NewRequest(http.MethodPost,
		"https://example.invalid/renew", strings.NewReader(body))
	request.ContentLength = -1
	envelope, err := readSLHProofV1Envelope(request, defaultSLHProofV1Limits())
	if err != nil || envelope.proof != "abc.def.ghi" ||
		!bytes.Equal(envelope.certificate, []byte{1, 2, 3}) ||
		string(envelope.request) != `{ "csr" : "one" }` {
		t.Fatalf("valid chunked envelope changed: %v", err)
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []int64{0, -1} {
		limits := defaultSLHProofV1Limits()
		limits.bodyBytes = int64(len(body)) + extra
		request := httptest.NewRequest(http.MethodPost,
			"https://example.invalid/renew", strings.NewReader(body))
		_, err := readSLHProofV1Envelope(request, limits)
		if (err != nil) != (extra == -1) {
			t.Fatalf("body bound offset %d: %v", extra, err)
		}
		if err := request.Body.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSLHProofV1EnvelopeCertificateBoundaries(t *testing.T) {
	limits := defaultSLHProofV1Limits()
	exact := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x51},
		int(limits.certificateBytes)))
	tooLarge := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x52},
		int(limits.certificateBytes)+1))
	for _, test := range []struct {
		name          string
		certificate   string
		intermediates string
		refused       bool
	}{
		{"leaf exact", fmt.Sprintf("%q", exact), `[]`, false},
		{"leaf plus one", fmt.Sprintf("%q", tooLarge), `[]`, true},
		{"intermediate exact", fmt.Sprintf("%q", exact),
			fmt.Sprintf("[%q]", exact), false},
		{"intermediate plus one", fmt.Sprintf("%q", exact),
			fmt.Sprintf("[%q]", tooLarge), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := testSLHProofV1Body(test.certificate,
				test.intermediates, `{}`)
			_, err := parseSLHProofV1Envelope([]byte(body), limits)
			if (err != nil) != test.refused {
				t.Fatalf("certificate boundary: %v", err)
			}
		})
	}
}

func TestSLHProofV1EnvelopeRequestWhitespace(t *testing.T) {
	body := testSLHProofV1Body(`"AQID"`, `[]`, `  { "csr" : "value" }  `)
	envelope, err := parseSLHProofV1Envelope([]byte(body), defaultSLHProofV1Limits())
	if err != nil || string(envelope.request) != `{ "csr" : "value" }` {
		t.Fatalf("request JSON bytes changed: %q err=%v", envelope.request, err)
	}
}

func TestSLHProofV1EnvelopeJSONDepth(t *testing.T) {
	for _, test := range []struct {
		name    string
		arrays  int
		refused bool
	}{
		{"envelope boundary", 9998, false},
		{"envelope boundary plus one", 9999, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := `{"nested":` + strings.Repeat("[", test.arrays) +
				`0` + strings.Repeat("]", test.arrays) + `}`
			body := testSLHProofV1Body(`"AQID"`, `[]`, request)
			if json.Valid([]byte(body)) == test.refused {
				t.Fatal("test case does not match the whole-envelope JSON boundary")
			}
			_, err := parseSLHProofV1Envelope([]byte(body), defaultSLHProofV1Limits())
			if (err != nil) != test.refused {
				t.Fatalf("JSON nesting verdict: %v", err)
			}
		})
	}
}

func TestSLHProofV1EnvelopeRejectsAmbiguousOrOversizedInput(t *testing.T) {
	certificate := fmt.Sprintf("%q", base64.StdEncoding.EncodeToString([]byte{1, 2, 3}))
	valid := testSLHProofV1Body(certificate, `[]`, `{}`)
	for _, test := range []struct {
		name string
		body string
	}{
		{"duplicate proof", strings.TrimSuffix(valid, "}") + `,"proof":"other"}`},
		{"escaped duplicate proof", strings.TrimSuffix(valid, "}") + `,"\u0070roof":"other"}`},
		{"duplicate request", testSLHProofV1Body(certificate, `[]`, `{"a":1,"a":2}`)},
		{"nested duplicate", testSLHProofV1Body(certificate, `[]`, `{"a":{"x":1,"x":2}}`)},
		{"unknown envelope", strings.TrimSuffix(valid, "}") + `,"role":"admin"}`},
		{"null certificate", testSLHProofV1Body(`null`, `[]`, `{}`)},
		{"null intermediates", testSLHProofV1Body(certificate, `null`, `{}`)},
		{"no request object", testSLHProofV1Body(certificate, `[]`, `[]`)},
		{"untrusted second JSON", valid + `{}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseSLHProofV1Envelope([]byte(test.body),
				defaultSLHProofV1Limits()); err == nil {
				t.Fatal("invalid envelope accepted")
			}
		})
	}
	limits := defaultSLHProofV1Limits()
	limits.certificateBytes = 2
	if _, err := parseSLHProofV1Envelope([]byte(valid), limits); err == nil {
		t.Fatal("oversized certificate accepted")
	}
	limits = defaultSLHProofV1Limits()
	limits.proofBytes = int64(len("abc.def.ghi")) - 1
	if _, err := parseSLHProofV1Envelope([]byte(valid), limits); err == nil {
		t.Fatal("oversized proof accepted")
	}
	request := httptest.NewRequest(http.MethodPost,
		"https://example.invalid/renew", strings.NewReader(valid))
	request.Header.Set("Content-Encoding", "gzip")
	if _, err := readSLHProofV1Envelope(request, defaultSLHProofV1Limits()); err == nil {
		t.Fatal("compressed request accepted")
	}
	if err := request.Body.Close(); err != nil {
		t.Fatal(err)
	}
}
