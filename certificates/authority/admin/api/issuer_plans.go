// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func issuerPlans(action string) issuerEndpoint {
	return func(_ *authority.IssuerAdministration, r *http.Request) (any, error) {
		a, ok := mustAuthority(r.Context()).(*authority.Authority)
		if !ok {
			return nil, authority.ErrIssuerPermission
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			return nil, registry.ErrInvalid
		}
		var call authority.IssuerPlanCall
		if action == "read" {
			call.Lookup = chi.URLParam(r, "id")
			return a.ManageIssuerPlan(r.Context(), call)
		}
		if action != "plan" {
			call.ID = canonicalAdminID(chi.URLParam(r, "id"))
			if call.ID == uuid.Nil {
				return nil, registry.ErrInvalid
			}
		}
		limit := int64(issuerCommandLimit)
		if action == "apply" {
			limit = authority.IssuerPlanApplyLimit
		} else if action == "import" {
			limit = authority.IssuerPlanImportLimit
		}
		if r.Body == nil {
			return nil, registry.ErrInvalid
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			return nil, registry.ErrInvalid
		}
		if int64(len(raw)) > limit {
			return nil, &http.MaxBytesError{Limit: limit}
		}
		switch action {
		case "plan":
			call.Create = new(authority.IssuerPlanRequest)
			err = rajson.Decode(raw, call.Create)
		case "apply":
			call.Apply = new(authority.IssuerPlanApproval)
			var wire struct {
				Name        string `json:"name"`
				Version     uint64 `json:"version"`
				Fingerprint string `json:"fingerprint"`
				Transfer    string `json:"transfer,omitempty"`
			}
			if rajson.Decode(raw, &wire) != nil || wire.Transfer == "" && len(raw) > issuerCommandLimit {
				return nil, registry.ErrInvalid
			}
			err = json.Unmarshal(raw, call.Apply)
		case "import":
			// Byte strings use the standard JSON base64 representation. Reject numeric
			// arrays, nested provider metadata and absent version (including version 0).
			var wire struct {
				Name       string   `json:"name"`
				Version    *uint64  `json:"version"`
				Chain      []string `json:"chain"`
				CRL        string   `json:"parentCRL"`
				Continuity string   `json:"continuity,omitempty"`
			}
			if rajson.Decode(raw, &wire) != nil || wire.Version == nil || len(wire.Chain) < 2 || wire.CRL == "" || bytes.ContainsRune(raw, '\x00') {
				return nil, registry.ErrInvalid
			}
			call.Import = new(authority.IssuerPlanImport)
			err = json.Unmarshal(raw, call.Import)
		default:
			return nil, registry.ErrInvalid
		}
		if err != nil {
			return nil, registry.ErrInvalid
		}
		return a.ManageIssuerPlan(r.Context(), call)
	}
}
