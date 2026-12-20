// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

var errPublicValidation = errors.New("ACME challenge requires a public DNS destination")

// PublicDNSName accepts ASCII DNS labels under a recognized ICANN TLD.
// The caller removes a permitted leading wildcard before this check.
func PublicDNSName(name string) bool {
	if len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	name = strings.ToLower(name)
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	_, icann := publicsuffix.PublicSuffix(labels[len(labels)-1])
	_, err := publicsuffix.EffectiveTLDPlusOne(name)
	return icann && err == nil && name != "home.arpa" && !strings.HasSuffix(name, ".arpa")
}

// IsGlobalUnicast also accepts private and special-purpose addresses.
// Exclude nonpublic networks before dialing a numeric destination.
var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && ip.As16()[0]>>5 != 1 {
		return false
	}
	for _, prefix := range specialNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// HTTP-01 may supply a rooted host in strict FQDN mode. Strip at most one
// root label for validation and always use an absolute name for DNS lookups.
// Order identifiers still use PublicDNSName without this transport conversion.
func publicHTTP01FQDN(host string) (string, bool) {
	name := strings.TrimSuffix(host, ".")
	if !PublicDNSName(name) {
		return "", false
	}
	return name + ".", true
}

func dialPublicValidation(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || (port != "80" && port != "443") {
		return nil, errPublicValidation
	}
	fqdn, ok := publicHTTP01FQDN(host)
	if !ok {
		return nil, errPublicValidation
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", fqdn)
	if err != nil || len(ips) == 0 || len(ips) > 64 {
		return nil, errPublicValidation
	}
	for _, ip := range ips {
		if !publicAddress(ip) {
			return nil, errPublicValidation
		}
	}
	var dialer net.Dialer
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errPublicValidation
}

type publicValidationClient struct{ ctx context.Context }

// NewPublicValidationClient limits the public provisioner to DNS-01 and
// HTTP-01. Private PKIs retain the existing validation client.
func NewPublicValidationClient(ctx context.Context) Client { return publicValidationClient{ctx} }

func allowedChallengeURL(u *url.URL) bool {
	if u == nil || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return false
	}
	if _, ok := publicHTTP01FQDN(u.Hostname()); !ok {
		return false
	}
	return u.Scheme == "http" && (u.Port() == "" || u.Port() == "80") ||
		u.Scheme == "https" && (u.Port() == "" || u.Port() == "443")
}

func (v publicValidationClient) Get(raw string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(v.ctx, http.MethodGet, raw, nil)
	if err != nil || !allowedChallengeURL(req.URL) {
		return nil, errPublicValidation
	}
	c := http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{DialContext: dialPublicValidation, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 10 || !allowedChallengeURL(r.URL) {
				return errPublicValidation
			}
			return nil
		},
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, errPublicValidation
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, errPublicValidation
	}
	// A hard read limit must not turn a truncated response into a match.
	body, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	closeErr := res.Body.Close()
	if err != nil || closeErr != nil || len(body) > 4096 {
		return nil, errPublicValidation
	}
	res.Body = io.NopCloser(strings.NewReader(string(body)))
	return res, nil
}

func (v publicValidationClient) LookupTxt(name string) ([]string, error) {
	fqdn := strings.TrimSuffix(name, ".")
	host, found := strings.CutPrefix(fqdn, "_acme-challenge.")
	if !found || !PublicDNSName(host) {
		return nil, errPublicValidation
	}
	ctx, cancel := context.WithTimeout(v.ctx, 30*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupTXT(ctx, fqdn+".")
}

func (publicValidationClient) TLSDial(string, string, *tls.Config) (*tls.Conn, error) {
	return nil, errPublicValidation
}
