// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
)

// GetOrDeactivateAuthorization implements RFC 8555's POST-as-GET and
// account-authorized deactivation on the same authorization resource.
func GetOrDeactivateAuthorization(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	payload, err := payloadFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	if payload.isPostAsGet {
		GetAuthorization(w, r)
		return
	}
	if err := decodeAuthorizationDeactivation(payload.value); err != nil {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
			"invalid authorization deactivation request"))
		return
	}
	account, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)
	authorization, err := db.GetAuthorization(ctx, chi.URLParam(r, "authzID"))
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err,
			"error retrieving authorization for deactivation"))
		return
	}
	if authorization.AccountID != account.ID {
		render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
			"account does not own authorization"))
		return
	}
	switch authorization.Status {
	case acme.StatusPending, acme.StatusValid:
		authorization.Status = acme.StatusDeactivated
		if err := db.UpdateAuthorization(ctx, authorization); err != nil {
			render.Error(w, r, acme.WrapErrorISE(err,
				"error deactivating authorization"))
			return
		}
		if authorization.Identifier.Type == acme.PoP {
			authorization, err = db.GetAuthorization(ctx, authorization.ID)
			if err != nil || authorization == nil || authorization.AccountID != account.ID || authorization.Status != acme.StatusDeactivated {
				render.Error(w, r, acme.NewErrorISE("PoP deactivation could not be confirmed"))
				return
			}
		}
	case acme.StatusDeactivated:
		// Repeating the same request does not restore an authorization.
	default:
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
			"authorization cannot be deactivated in its current state"))
		return
	}
	linker.LinkAuthorization(ctx, authorization)
	w.Header().Set("Location", linker.GetLink(ctx, acme.AuthzLinkType,
		authorization.ID))
	render.JSON(w, r, authorization)
}

func decodeAuthorizationDeactivation(data []byte) error {
	if len(data) == 0 || len(data) > 256 {
		return errors.New("invalid authorization deactivation payload")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') || !decoder.More() {
		return errors.New("invalid authorization deactivation object")
	}
	field, err := decoder.Token()
	if err != nil || field != "status" {
		return errors.New("invalid authorization deactivation field")
	}
	var status acme.Status
	if decoder.Decode(&status) != nil || status != acme.StatusDeactivated ||
		decoder.More() {
		return errors.New("invalid authorization deactivation status")
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return errors.New("invalid authorization deactivation object")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("authorization deactivation has trailing data")
	}
	return nil
}
