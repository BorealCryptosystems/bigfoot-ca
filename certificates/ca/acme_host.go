// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// requireCanonicalACMEHost rejects requests sent with a Host other than the
// configured public ACME origin. Reverse proxies must preserve that Host.
func requireCanonicalACMEHost(origin string, next http.Handler) http.Handler {
	expected, _ := normalizedACMEHost(strings.TrimPrefix(origin, "https://"))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actual, ok := normalizedACMEHost(r.Host)
		if !ok || actual != expected {
			http.Error(w, "unrecognized ACME host", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func normalizedACMEHost(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > 300 || strings.ContainsAny(raw, "%/?#\\@") {
		return "", false
	}
	for index := 0; index < len(raw); index++ {
		if raw[index] < 0x21 || raw[index] > 0x7e {
			return "", false
		}
	}
	u, err := url.Parse("https://" + raw)
	if err != nil || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" ||
		strings.HasSuffix(u.Host, ":") || u.String() != "https://"+raw {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", false
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	port := 443
	if rawPort := u.Port(); rawPort != "" {
		port, err = strconv.Atoi(rawPort)
		if err != nil || port < 1 || port > 65535 {
			return "", false
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), true
}
