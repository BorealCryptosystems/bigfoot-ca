// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func TestSelectSLHProofV1MediaType(t *testing.T) {
	tests := []struct {
		name     string
		headers  []string
		selected bool
		refused  bool
	}{
		{name: "absent"},
		{name: "classic", headers: []string{"application/json"}},
		{name: "classic duplicate remains inherited", headers: []string{"application/json; charset=utf-8; charset=utf-8"}},
		{name: "two classic lines remain inherited", headers: []string{"application/json", "application/pem-certificate-chain"}},
		{name: "quoted SLH-DSA is not a claim", headers: []string{`application/json; note="application/vnd.borealcryptosystems.bigfoot-ca-proof+json"`}},
		{name: "exact", headers: []string{SLHProofV1MediaType}, selected: true},
		{name: "case and charset", headers: []string{"Application/Vnd.BorealCryptosystems.Bigfoot-Ca-Proof+Json; Charset=UTF-8"}, selected: true},
		{name: "unsupported charset", headers: []string{SLHProofV1MediaType + "; charset=iso-8859-1"}, refused: true},
		{name: "unsupported parameter", headers: []string{SLHProofV1MediaType + "; boundary=x"}, refused: true},
		{name: "duplicate charset", headers: []string{SLHProofV1MediaType + "; charset=utf-8; charset=utf-8"}, refused: true},
		{name: "quoted semicolon is not a duplicate", headers: []string{SLHProofV1MediaType + `; charset="utf-8; charset=utf-8"`}, refused: true},
		{name: "multiple lines", headers: []string{SLHProofV1MediaType, "application/json"}, refused: true},
		{name: "comma combined", headers: []string{SLHProofV1MediaType + ", application/json"}, refused: true},
		{name: "classic then SLH-DSA combined", headers: []string{"application/json, " + SLHProofV1MediaType}, refused: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodPost, "https://ca.example.invalid/renew", nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range test.headers {
				request.Header.Add("Content-Type", value)
			}
			selected, err := selectSLHProofV1MediaType(request,
				config.DefaultSLHProofHeaderBytes)
			if (err != nil) != test.refused || selected != test.selected {
				t.Fatalf("selected=%v err=%v", selected, err)
			}
		})
	}
	request, err := http.NewRequest(http.MethodPost, "https://ca.example.invalid/renew", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", SLHProofV1MediaType)
	if selected, err := selectSLHProofV1MediaType(request,
		int64(len(SLHProofV1MediaType))); err != nil || !selected {
		t.Fatalf("exact content type limit refused: %v", err)
	}
	if selected, err := selectSLHProofV1MediaType(request,
		int64(len(SLHProofV1MediaType)-1)); err == nil || selected {
		t.Fatal("content type limit plus one accepted")
	}
}
