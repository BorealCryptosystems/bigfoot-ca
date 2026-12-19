// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package acmeorigin validates the public HTTPS origin used in ACME links.
package acmeorigin

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// Parse accepts one exact ASCII HTTPS origin. A percent-encoded authority is
// refused because net/url decodes it before Hostname and can silently change
// the host used by links, DNS, TLS and the protected JWS URL.
func Parse(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 300 || strings.Contains(raw, "%") {
		return nil, errors.New("ACME public origin is invalid")
	}
	for index := 0; index < len(raw); index++ {
		if raw[index] < 0x21 || raw[index] > 0x7e {
			return nil, errors.New("ACME public origin must be printable ASCII")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Path != "" || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.RawFragment != "" || u.Opaque != "" || u.String() != raw {
		return nil, errors.New("ACME public origin must be exact HTTPS authority")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("ACME public origin has an empty port")
	}
	if port := u.Port(); port != "" {
		n, parseErr := strconv.Atoi(port)
		if parseErr != nil || n < 1 || n > 65535 || n == 443 ||
			strconv.Itoa(n) != port {
			return nil, errors.New("ACME public origin has an invalid port")
		}
	}
	if !validHost(u.Hostname()) || u.Host != canonicalAuthority(u.Hostname(), u.Port()) {
		return nil, errors.New("ACME public origin has an invalid host")
	}
	return u, nil
}

func validHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String() == host
	}
	if strings.ContainsAny(host, ":/\\[]%") {
		return false
	}
	if host == "" || len(host) > 253 || strings.HasSuffix(host, ".") ||
		strings.ToLower(host) != host {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for index := 0; index < len(label); index++ {
			char := label[index]
			if char >= 'a' && char <= 'z' {
				continue
			}
			if char >= '0' && char <= '9' {
				continue
			}
			if char == '-' {
				continue
			}
			return false
		}
	}
	// Clients may parse a numeric final label as an IPv4 address, including
	// legacy hexadecimal spellings. Only a canonical IP is admitted above.
	if numericFinalLabel(labels[len(labels)-1]) {
		return false
	}
	canonical, err := idna.Lookup.ToASCII(host)
	return err == nil && canonical == host
}

func numericFinalLabel(label string) bool {
	if strings.HasPrefix(label, "0x") {
		if len(label) == 2 {
			return true
		}
		for _, char := range label[2:] {
			if char < '0' || char > '9' && (char < 'a' || char > 'f') {
				return false
			}
		}
		return true
	}
	for _, char := range label {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func canonicalAuthority(host, port string) string {
	if strings.Contains(host, ":") {
		if port == "" {
			return "[" + host + "]"
		}
		return net.JoinHostPort(host, port)
	}
	if port == "" {
		return host
	}
	return host + ":" + port
}
