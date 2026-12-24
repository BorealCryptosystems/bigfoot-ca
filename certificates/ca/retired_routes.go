// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net/http"
	"strings"
)

// Keep distribution and authenticated revocation reachable. In particular,
// no issuance, account mutation or recovery endpoint is exposed.
func restrictRetiredRoutes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/1.0")
		// Only the native API has a 1.0 mount. Preserve the original
		// request URL for ACME's protected JWS URL check.
		acmePath := r.URL.Path
		if strings.HasPrefix(acmePath, "/2.0/acme/") {
			acmePath = strings.TrimPrefix(acmePath, "/2.0")
		}
		parts := strings.SplitN(acmePath, "/", 5)
		acme := len(parts) == 4 && parts[0] == "" && parts[1] == "acme" &&
			parts[2] != "" && parts[2] != "." && parts[2] != ".." && !strings.ContainsAny(parts[2], "%\\")
		if r.URL.RawPath == "" {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				switch p {
				case "/health", "/crl", "/roots", "/roots.pem", "/intermediates", "/intermediates.pem", "/federation", "/provisioners":
					next.ServeHTTP(w, r)
					return
				}
				if acme && (parts[3] == "directory" || parts[3] == "new-nonce") {
					next.ServeHTTP(w, r)
					return
				}
			case http.MethodPost:
				if p == "/revoke" || acme && parts[3] == "revoke-cert" {
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		http.Error(w, "issuer retired", http.StatusForbidden)
	})
}
