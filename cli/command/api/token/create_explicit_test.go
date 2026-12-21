// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package token

import (
	"crypto/tls"
	"flag"
	"net/http"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestConfiguredTokenAPIURLRequiresExplicitHTTPS(t *testing.T) {
	for _, test := range []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "explicit HTTPS", value: "https://gateway.example.test/base", want: "https://gateway.example.test/base/api/auth"},
		{name: "missing", wantErr: true},
		{name: "HTTP", value: "http://gateway.example.test", wantErr: true},
		{name: "credentials", value: "https://user@gateway.example.test", wantErr: true},
		{name: "query", value: "https://gateway.example.test/?x=1", wantErr: true},
		{name: "fragment", value: "https://gateway.example.test/#x", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			selected, err := configuredTokenAPIURL(test.value)
			if (err != nil) != test.wantErr || (!test.wantErr && selected != test.want) {
				t.Fatalf("configuredTokenAPIURL() = %q, %v", selected, err)
			}
		})
	}
}

func TestCreateTokenWithoutSelectedAPIRefusesBeforeKeyRead(t *testing.T) {
	set := flag.NewFlagSet("token", flag.ContinueOnError)
	set.String("api-url", "", "")
	if err := set.Parse([]string{"team", "missing.crt", "missing.key"}); err != nil {
		t.Fatal(err)
	}
	if err := createAction(cli.NewContext(cli.NewApp(), set, nil)); err == nil ||
		!strings.Contains(err.Error(), "--api-url") {
		t.Fatalf("create token without API = %v", err)
	}
}

func TestTokenClientRefusesRedirect(t *testing.T) {
	client := tokenHTTPClient(tls.Certificate{})
	if err := client.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("token API redirect policy = %v", err)
	}
}

func TestTokenResponseBounds(t *testing.T) {
	for _, test := range []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "valid", body: `{"token":"test"}`},
		{name: "trailing object", body: `{"token":"test"}{}`, wantErr: true},
		{name: "oversized", body: strings.Repeat(" ", maxTokenResponseBytes+1), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := readTokenResponse(strings.NewReader(test.body))
			if (err != nil) != test.wantErr {
				t.Fatalf("readTokenResponse() = %v", err)
			}
		})
	}
}
