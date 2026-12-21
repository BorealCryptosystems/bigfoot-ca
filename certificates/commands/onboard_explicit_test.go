// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package commands

import (
	"flag"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestConfiguredOnboardingURLRequiresExplicitHTTPS(t *testing.T) {
	for _, test := range []struct {
		name    string
		value   string
		wantErr bool
	}{
		{name: "explicit HTTPS", value: "https://onboard.example.test/onboarding/"},
		{name: "missing", wantErr: true},
		{name: "HTTP", value: "http://onboard.example.test/onboarding/", wantErr: true},
		{name: "credentials", value: "https://user@onboard.example.test/", wantErr: true},
		{name: "query", value: "https://onboard.example.test/?token=secret", wantErr: true},
		{name: "fragment", value: "https://onboard.example.test/#fragment", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("BIGFOOT_CA_ONBOARDING_URL", test.value)
			selected, err := configuredOnboardingURL()
			if (err != nil) != test.wantErr {
				t.Fatalf("configuredOnboardingURL() = %v, %v", selected, err)
			}
			if !test.wantErr && selected.String() != test.value {
				t.Fatalf("selected URL = %q", selected)
			}
		})
	}
}

func TestOnboardWithoutSelectedServiceRefusesBeforeNetwork(t *testing.T) {
	t.Setenv("BIGFOOT_CA_ONBOARDING_URL", "")
	set := flag.NewFlagSet("onboard", flag.ContinueOnError)
	if err := set.Parse([]string{"test-token"}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := onboardAction(ctx); err == nil ||
		!strings.Contains(err.Error(), "BIGFOOT_CA_ONBOARDING_URL") {
		t.Fatalf("onboard without service = %v", err)
	}
}

func TestOnboardingClientRefusesRedirect(t *testing.T) {
	if err := onboardingHTTPClient().CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("onboarding redirect policy = %v", err)
	}
}

func TestOnboardingResponseBounds(t *testing.T) {
	for _, test := range []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "valid", body: `{"name":"test"}`},
		{name: "trailing object", body: `{"name":"test"}{}`, wantErr: true},
		{name: "oversized", body: strings.Repeat(" ", maxOnboardingResponseBytes+1), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var result onboardingConfiguration
			err := readJSON(io.NopCloser(strings.NewReader(test.body)), &result)
			if (err != nil) != test.wantErr {
				t.Fatalf("readJSON() = %v", err)
			}
		})
	}
}
