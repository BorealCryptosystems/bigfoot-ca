// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"
	"strings"
	"testing"
)

type routeCollector map[string]bool

func (r routeCollector) MethodFunc(method, pattern string, _ http.HandlerFunc) {
	r[method+" "+pattern] = true
}

func TestRouteMTCExcludesClassicAndSSHOperations(t *testing.T) {
	routes := make(routeCollector)
	RouteMTC(routes)
	for _, route := range []string{"GET /health", "GET /crl", "GET /provisioners"} {
		if !routes[route] {
			t.Errorf("required MTC read route missing: %s", route)
		}
	}
	for route := range routes {
		if !strings.HasPrefix(route, "GET ") {
			t.Errorf("MTC role mounted a mutation: %s", route)
		}
		if strings.HasPrefix(route, "GET /ssh/") {
			t.Errorf("MTC role mounted an SSH route: %s", route)
		}
	}
}
