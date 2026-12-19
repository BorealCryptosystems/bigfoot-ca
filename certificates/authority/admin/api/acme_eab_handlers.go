// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/smallstep/linkedca"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	caapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
)

const maxEABAdminBodyBytes = 2048
const maxEABAdminPageSize = 32
const defaultEABAdminPageSize = 16

func authorizedEABStore(r *http.Request) (
	acme.DB, *linkedca.Provisioner, error,
) {
	ctx := r.Context()
	actor, actorOK := linkedca.AdminFromContext(ctx)
	provisioner, provisionerOK := linkedca.ProvisionerFromContext(ctx)
	if !actorOK || !provisionerOK || provisioner.GetId() == "" {
		return nil, nil, admin.NewError(admin.ErrorUnauthorizedType,
			"EAB administration is unavailable")
	}
	if provisioner.GetDetails().GetACME() == nil ||
		!provisioner.GetDetails().GetACME().GetRequireEab() {
		return nil, nil, admin.NewError(admin.ErrorBadRequestType,
			"EAB is not enabled for this provisioner")
	}
	if actor.Type != linkedca.Admin_SUPER_ADMIN &&
		(actor.Type != linkedca.Admin_ADMIN ||
			actor.GetProvisionerId() != provisioner.GetId()) {
		return nil, nil, admin.NewError(admin.ErrorUnauthorizedType,
			"administrator cannot manage this provisioner")
	}
	store, ok := acme.DatabaseFromContext(ctx)
	if !ok || store == nil {
		return nil, nil, admin.NewErrorISE("EAB storage is unavailable")
	}
	return store, provisioner, nil
}

func (h *acmeAdminResponder) getExternalAccountKeys(
	w http.ResponseWriter, r *http.Request,
) {
	w.Header().Set("Cache-Control", "no-store")
	store, provisioner, err := authorizedEABStore(r)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	reference := chi.URLParam(r, "reference")
	if reference != "" {
		if len(reference) > 256 ||
			len(provisioner.GetId())+2+len(reference) > 255 {
			render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
				"EAB reference is too long"))
			return
		}
		key, err := store.GetExternalAccountKeyByReference(r.Context(),
			provisioner.GetId(), reference)
		if err != nil || key == nil {
			if err == nil || acme.IsErrNotFound(err) ||
				isACMEUnauthorized(err) {
				render.Error(w, r, admin.NewError(admin.ErrorNotFoundType,
					"EAB key not found"))
			} else {
				render.Error(w, r, admin.WrapErrorISE(err,
					"error reading EAB key"))
			}
			return
		}
		if key.ProvisionerID != provisioner.GetId() || key.Reference != reference {
			render.Error(w, r, admin.NewErrorISE(
				"EAB reference index is inconsistent"))
			return
		}
		response := eakToLinked(key)
		response.HmacKey = nil
		render.ProtoJSON(w, response)
		return
	}
	cursor, limit, err := caapi.ParseCursor(r)
	if err != nil || len(cursor) > 255 || limit < 0 ||
		limit > maxEABAdminPageSize {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"invalid EAB list cursor or limit"))
		return
	}
	if limit == 0 {
		limit = defaultEABAdminPageSize
	}
	keys, next, err := store.GetExternalAccountKeys(r.Context(),
		provisioner.GetId(), cursor, limit)
	if err != nil {
		render.Error(w, r, admin.WrapErrorISE(err, "error listing EAB keys"))
		return
	}
	if len(keys) > limit || len(next) > 255 {
		render.Error(w, r, admin.NewErrorISE("EAB list exceeded its bounds"))
		return
	}
	response := &GetExternalAccountKeysResponse{
		EAKs:       make([]*linkedca.EABKey, 0, len(keys)),
		NextCursor: next,
	}
	for _, key := range keys {
		if key == nil || key.ProvisionerID != provisioner.GetId() {
			render.Error(w, r, admin.NewErrorISE(
				"EAB list contains another provisioner"))
			return
		}
		public := eakToLinked(key)
		public.HmacKey = nil
		response.EAKs = append(response.EAKs, public)
	}
	render.JSON(w, r, response)
}

func (h *acmeAdminResponder) createExternalAccountKey(
	w http.ResponseWriter, r *http.Request,
) {
	w.Header().Set("Cache-Control", "no-store")
	store, provisioner, err := authorizedEABStore(r)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	if r.Body == nil {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"EAB request body is missing"))
		return
	}
	var request CreateExternalAccountKeyRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body,
		maxEABAdminBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"invalid EAB request body"))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"EAB request contains trailing data"))
		return
	}
	if err := request.Validate(); err != nil ||
		request.Reference != "" &&
			len(provisioner.GetId())+2+len(request.Reference) > 255 {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"EAB reference exceeds storage key limit"))
		return
	}
	if request.Reference != "" {
		key, err := store.GetExternalAccountKeyByReference(r.Context(),
			provisioner.GetId(), request.Reference)
		if err == nil && key != nil {
			render.Error(w, r, admin.NewError(admin.ErrorConflictType,
				"EAB reference already exists"))
			return
		}
		if err != nil && !acme.IsErrNotFound(err) {
			render.Error(w, r, admin.WrapErrorISE(err,
				"error checking EAB reference"))
			return
		}
	}
	key, err := store.CreateExternalAccountKey(r.Context(),
		provisioner.GetId(), request.Reference)
	if err != nil {
		if errors.Is(err, acme.ErrEABReferenceExists) {
			render.Error(w, r, admin.NewError(admin.ErrorConflictType,
				"EAB reference already exists"))
			return
		}
		render.Error(w, r, admin.WrapErrorISE(err,
			"EAB creation outcome is uncertain"))
		return
	}
	if key == nil || key.ID == "" || len(key.HmacKey) == 0 ||
		key.ProvisionerID != provisioner.GetId() ||
		key.Reference != request.Reference {
		render.Error(w, r, admin.NewErrorISE("created EAB key is invalid"))
		return
	}
	render.ProtoJSONStatus(w, eakToLinked(key), http.StatusCreated)
}

func (h *acmeAdminResponder) deleteExternalAccountKey(
	w http.ResponseWriter, r *http.Request,
) {
	w.Header().Set("Cache-Control", "no-store")
	store, provisioner, err := authorizedEABStore(r)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	keyID := chi.URLParam(r, "id")
	if keyID == "" || len(keyID) > 255 {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"invalid EAB key identifier"))
		return
	}
	key, err := store.GetExternalAccountKey(r.Context(),
		provisioner.GetId(), keyID)
	if err != nil || key == nil || key.ProvisionerID != provisioner.GetId() {
		if err == nil || acme.IsErrNotFound(err) ||
			isACMEUnauthorized(err) {
			render.Error(w, r, admin.NewError(admin.ErrorNotFoundType,
				"EAB key not found"))
		} else {
			render.Error(w, r, admin.WrapErrorISE(err,
				"error reading EAB key"))
		}
		return
	}
	if err := store.DeleteExternalAccountKey(r.Context(),
		provisioner.GetId(), keyID); err != nil {
		render.Error(w, r, admin.WrapErrorISE(err,
			"EAB deletion outcome is uncertain"))
		return
	}
	render.JSONStatus(w, r, DeleteResponse{Status: "ok"}, http.StatusOK)
}

func isACMEUnauthorized(err error) bool {
	var problem *acme.Error
	return errors.As(err, &problem) &&
		problem.Type == "urn:ietf:params:acme:error:unauthorized"
}
