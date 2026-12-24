// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto/rand"
	"crypto/tls"
	"flag"
	"net"
	"strings"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func identityContext(t *testing.T, args ...string) *cli.Context {
	t.Helper()
	flags := flag.NewFlagSet("identity", flag.ContinueOnError)
	flags.Bool("standalone", false, "")
	for _, name := range []string{"acme-challenge", "webroot", "http-listen", "tls-alpn-listen", "attestation-uri"} {
		flags.String(name, "", "")
	}
	if err := flags.Parse(args); err != nil {
		t.Fatal(err)
	}
	return cli.NewContext(cli.NewApp(), flags, nil)
}

func TestACMEIdentitySelection(t *testing.T) {
	for _, tc := range []struct {
		name, choice string
		ip, wild     bool
		offered      []acme.ChallengeType
		want         acme.ChallengeType
	}{
		{"prefer-http", "auto", false, false, []acme.ChallengeType{acme.DNS01, acme.TLSALPN01, acme.HTTP01}, acme.HTTP01},
		{"only-tls", "auto", false, false, []acme.ChallengeType{acme.TLSALPN01}, acme.TLSALPN01},
		{"no-fallback", "http-01", false, false, []acme.ChallengeType{acme.TLSALPN01}, ""},
		{"no-ip-dns", "dns-01", true, false, []acme.ChallengeType{acme.DNS01}, ""},
		{"wildcard-dns", "auto", false, true, []acme.ChallengeType{acme.HTTP01, acme.DNS01}, acme.DNS01},
		{"wildcard-no-tls", "tls-alpn-01", false, true, []acme.ChallengeType{acme.TLSALPN01}, ""},
		{"no-pop", "auto", false, false, []acme.ChallengeType{acme.POP01}, ""},
		{"no-duplicate", "auto", false, false, []acme.ChallengeType{acme.HTTP01, acme.HTTP01}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := identityContext(t, "--acme-challenge="+tc.choice)
			id := acme.Identifier{Type: acme.DNS, Value: "service.test"}
			if tc.ip {
				id = acme.Identifier{Type: acme.IP, Value: "127.0.0.1"}
			}
			az := &acme.Authorization{Status: acme.StatusPending, Wildcard: tc.wild, Identifier: id}
			for _, typ := range tc.offered {
				az.Challenges = append(az.Challenges, &acme.Challenge{Status: acme.StatusPending, Type: typ, Token: rand.Text(), URL: "https://ca.test/challenge/id"})
			}
			selected, err := selectIdentityChallenge(ctx, az)
			if tc.want == "" {
				if err == nil {
					t.Fatal("accepted incompatible method")
				}
				return
			}
			if err != nil || selected == nil || selected.Type != tc.want {
				t.Fatal("incorrect challenge selection")
			}
			selected.Token = "../bad"
			if _, err := selectIdentityChallenge(ctx, az); err == nil {
				t.Fatal("invalid token accepted")
			}
		})
	}
	for _, args := range [][]string{
		{"--acme-challenge=pop-01"}, {"--acme-challenge="}, {"--acme-challenge=dns-01", "--standalone"},
		{"--acme-challenge=tls-alpn-01", "--webroot=www"}, {"--tls-alpn-listen=:443", "--http-listen=:80"},
		{"--acme-challenge=http-01", "--tls-alpn-listen=:443"}, {"--attestation-uri=device", "--acme-challenge=dns-01"},
	} {
		if checkChallengeFlags(identityContext(t, args...)) == nil {
			t.Errorf("accepted %v", args)
		}
	}
	for _, name := range []string{"*", "**.test", "a.*.test", "a.test.\n", "*.127.0.0.1", "*.a.*.test"} {
		if checkChallengeDNS(name) == nil {
			t.Errorf("accepted %q", name)
		}
	}
	if checkChallengeIdentifiers(identityContext(t, "--acme-challenge=dns-01"), nil, []net.IP{net.IPv4(127, 0, 0, 1)}) == nil {
		t.Fatal("accepted DNS for an IP")
	}
	if checkChallengeIdentifiers(identityContext(t, "--webroot=www"), []string{"*.test"}, nil) == nil {
		t.Fatal("accepted HTTP webroot for wildcard")
	}
}

func TestACMEIdentityConfirmation(t *testing.T) {
	for _, input := range []string{"yes\n", "yes\r\n"} {
		if err := confirmDNS(strings.NewReader(input)); err != nil {
			t.Error(err)
		}
	}
	for _, input := range []string{"no\n", "", "yes", "yes unexpectedly\n", "YES\n", "\x00yes\n"} {
		if confirmDNS(strings.NewReader(input)) == nil {
			t.Fatal("accepted invalid confirmation")
		}
	}
}

func TestACMEIdentityTLSBinding(t *testing.T) {
	for _, tc := range []struct{ name, sni string }{
		{"example.test", "example.test"},
		{"127.0.0.1", "1.0.0.127.in-addr.arpa"},
		{"::1", "1." + strings.Repeat("0.", 31) + "ip6.arpa"},
	} {
		cfg, err := identityTLSConfig(tc.name, [32]byte{})
		if err != nil {
			t.Fatal(err)
		}
		hello := &tls.ClientHelloInfo{ServerName: tc.sni, SupportedProtos: []string{acmeValidationProtocol}}
		if _, err := cfg.GetCertificate(hello); err != nil {
			t.Fatal(err)
		}
		for _, protos := range [][]string{nil, {"http/1.1"}, {acmeValidationProtocol, "h2"}} {
			hello.SupportedProtos = protos
			if _, err := cfg.GetCertificate(hello); err == nil {
				t.Fatal("accepted wrong ALPN")
			}
		}
		hello.ServerName = "unrelated.test"
		hello.SupportedProtos = []string{acmeValidationProtocol}
		if _, err := cfg.GetCertificate(hello); err == nil {
			t.Fatal("accepted wrong SNI")
		}
	}
}
