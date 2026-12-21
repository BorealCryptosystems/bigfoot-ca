// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"flag"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestConfiguredTeamEndpointRequiresExplicitHTTPS(t *testing.T) {
	for _, test := range []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "explicit HTTPS", value: "https://config.example.test/teams/<>/authority", want: "https://config.example.test/teams/team-a/authority"},
		{name: "missing", wantErr: true},
		{name: "HTTP", value: "http://config.example.test/teams/<>/authority", wantErr: true},
		{name: "credentials", value: "https://user@config.example.test/", wantErr: true},
		{name: "fragment", value: "https://config.example.test/#x", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			selected, err := configuredTeamEndpoint(test.value, "team-a")
			if (err != nil) != test.wantErr || (!test.wantErr && selected != test.want) {
				t.Fatalf("configuredTeamEndpoint() = %q, %v", selected, err)
			}
		})
	}
}

func TestBootstrapTeamWithoutSelectedServiceRefusesBeforeNetwork(t *testing.T) {
	set := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	set.String("team-url", "", "")
	if err := BootstrapTeamAuthority(cli.NewContext(cli.NewApp(), set, nil),
		"team-a", "ssh"); err == nil || !strings.Contains(err.Error(), "--team-url") {
		t.Fatalf("team bootstrap without service = %v", err)
	}
}

func TestTeamBootstrapClientRefusesRedirect(t *testing.T) {
	if err := teamBootstrapHTTPClient().CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("team bootstrap redirect policy = %v", err)
	}
}

func TestTeamResponseBounds(t *testing.T) {
	for _, test := range []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "valid", body: `{"url":"https://ca.example.test"}`},
		{name: "trailing object", body: `{"url":"https://ca.example.test"}{}`, wantErr: true},
		{name: "oversized", body: strings.Repeat(" ", maxTeamResponseBytes+1), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var result bootstrapAPIResponse
			err := readJSON(io.NopCloser(strings.NewReader(test.body)), &result)
			if (err != nil) != test.wantErr {
				t.Fatalf("readJSON() = %v", err)
			}
		})
	}
}
