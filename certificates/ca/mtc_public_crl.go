// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
)

// serveMTCPublicCRL exposes only the fresh direct CRL already held in the
// authority's single MTC slot. Anonymous GET performs no signing or mutation.
func serveMTCPublicCRL(w http.ResponseWriter, r *http.Request,
	issuer *authority.Authority, maxBytes int,
) {
	if r.Method != http.MethodGet || r.URL.RawQuery != "" ||
		r.URL.EscapedPath() != r.URL.Path {
		http.NotFound(w, r)
		return
	}
	if issuer == nil || maxBytes <= 0 {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "CRL unavailable", http.StatusServiceUnavailable)
		return
	}
	current, err := issuer.GetCertificateRevocationList()
	if err != nil || current == nil || len(current.Data) == 0 ||
		len(current.Data) > maxBytes {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "CRL unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(current.Data)
}
