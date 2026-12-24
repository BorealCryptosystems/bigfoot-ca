// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/base64"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/smallstep/linkedca"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
)

// The authority-wide lookup deliberately requires a super administrator.
// No provisioner or object discovery occurs before this check.
func getRevocationStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	actor, ok := linkedca.AdminFromContext(r.Context())
	if !ok || actor.GetType() != linkedca.Admin_SUPER_ADMIN {
		render.Error(w, r, admin.NewError(admin.ErrorUnauthorizedType, "revocation status requires a super administrator"))
		return
	}
	encoded := chi.URLParam(r, "authority")
	if len(encoded) > base64.RawURLEncoding.EncodedLen(512) || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.ContentLength != 0 {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType, "invalid revocation query"))
		return
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	query := authority.RevocationQuery{AuthorityID: string(id), IssuerSHA256: chi.URLParam(r, "issuer"), Serial: chi.URLParam(r, "serial")}
	if err != nil || query.Validate() != nil || base64.RawURLEncoding.EncodeToString(id) != encoded {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType, "invalid revocation query"))
		return
	}
	report, err := authority.MustFromContext(r.Context()).RevocationStatus(query)
	if err != nil {
		render.Error(w, r, admin.NewError(admin.ErrorUnauthorizedType, "revocation scope unavailable"))
		return
	}
	render.JSON(w, r, report)
}
