// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/smallstep/linkedca"

	caapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

type slhProofAdminAuthority interface {
	SLHProofV1Policy() config.SLHProofPolicy
	AuthorizeAdminWithSLHProofV1(context.Context,
		authority.SLHProofV1RenewRequest,
		authority.SLHProofV1AdminTarget) (*linkedca.Admin, error)
	IssueAdminSLHProofV1Handle(context.Context,
		authority.SLHProofV1RenewRequest) (string, time.Time, error)
	RedeemAdminSLHProofV1Handle(context.Context, string,
		authority.SLHProofV1AdminTarget) (*linkedca.Admin, error)
}

func slhProofAdminAuthorityFromRequest(r *http.Request) (slhProofAdminAuthority, error) {
	if r == nil {
		return nil, errors.New("SLH administrative request is absent")
	}
	selected, ok := mustAuthority(r.Context()).(slhProofAdminAuthority)
	if !ok {
		return nil, errors.New("SLH administrative proof is unavailable")
	}
	return selected, nil
}

func slhProofAdminInput(envelope caapi.SLHProofV1Envelope) authority.SLHProofV1RenewRequest {
	return authority.SLHProofV1RenewRequest{
		Proof:            envelope.Proof,
		PresentedLeafDER: envelope.PresentedLeafDER,
		IntermediatesDER: envelope.IntermediatesDER,
		Request:          envelope.Request,
	}
}

func issueSLHProofAdminHandle(w http.ResponseWriter, r *http.Request) {
	selected, err := slhProofAdminAuthorityFromRequest(r)
	if err != nil {
		render.Error(w, r, admin.NewError(admin.ErrorUnauthorizedType,
			"SLH administrative proof is unavailable"))
		return
	}
	selectedMedia, err := caapi.SelectSLHProofV1MediaType(r,
		selected.SLHProofV1Policy().HeaderBytes)
	if err != nil || !selectedMedia {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"SLH administrative proof media type is required"))
		return
	}
	envelope, err := caapi.ReadSLHProofV1Envelope(r, selected.SLHProofV1Policy())
	if err != nil {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"SLH administrative proof envelope is invalid"))
		return
	}
	handle, expires, err := selected.IssueAdminSLHProofV1Handle(r.Context(),
		slhProofAdminInput(envelope))
	if err != nil {
		render.Error(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	render.JSONStatus(w, r, struct {
		Handle  string    `json:"handle"`
		Expires time.Time `json:"expires"`
	}{Handle: handle, Expires: expires}, http.StatusCreated)
}

func slhProofAdminTargetFromRequest(r *http.Request) (
	authority.SLHProofV1AdminTarget, error,
) {
	var target authority.SLHProofV1AdminTarget
	if r == nil || r.URL == nil || chi.RouteContext(r.Context()) == nil {
		return target, errors.New("SLH administrative route is unavailable")
	}
	pattern := chi.RouteContext(r.Context()).RoutePattern()
	if !strings.HasPrefix(pattern, "/admin/") {
		return target, errors.New("SLH administrative route is unavailable")
	}
	pattern = strings.TrimPrefix(pattern, "/admin")
	parameters := make(map[string]string)
	for remaining := pattern; ; {
		_, after, exists := strings.Cut(remaining, "{")
		if !exists {
			break
		}
		name, rest, closed := strings.Cut(after, "}")
		if !closed || name == "" {
			return target, errors.New("SLH administrative route is invalid")
		}
		parameters["path:"+name] = chi.URLParam(r, name)
		remaining = rest
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return target, errors.New("SLH administrative query is invalid")
	}
	for _, values := range query {
		if len(values) != 1 {
			return target, errors.New("SLH administrative query is ambiguous")
		}
	}
	parameters["query"] = query.Encode()
	target.Method = r.Method
	target.Route = "admin:" + strings.ToLower(r.Method) + ":" + pattern
	target.Parameters = parameters
	return target, nil
}

func authorizeSLHProofAdminRequest(w http.ResponseWriter,
	r *http.Request,
) (*linkedca.Admin, *http.Request, bool) {
	selected, err := slhProofAdminAuthorityFromRequest(r)
	if err != nil {
		render.Error(w, r, admin.NewError(admin.ErrorUnauthorizedType,
			"SLH administrative proof is unavailable"))
		return nil, nil, false
	}
	target, err := slhProofAdminTargetFromRequest(r)
	if err != nil {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"SLH administrative target is invalid"))
		return nil, nil, false
	}
	if r.Method == http.MethodGet || r.Method == http.MethodDelete {
		if r.Body != nil {
			body, readErr := io.ReadAll(io.LimitReader(r.Body, 1))
			closeErr := r.Body.Close()
			if readErr != nil || closeErr != nil || len(body) != 0 {
				render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
					"SLH administrative handle target has a body"))
				return nil, nil, false
			}
		}
		values := r.Header.Values("Authorization")
		if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") ||
			strings.TrimPrefix(values[0], "Bearer ") == "" {
			render.Error(w, r, admin.NewError(admin.ErrorUnauthorizedType,
				"SLH administrative handle is absent"))
			return nil, nil, false
		}
		actor, err := selected.RedeemAdminSLHProofV1Handle(r.Context(),
			strings.TrimPrefix(values[0], "Bearer "), target)
		if err != nil {
			render.Error(w, r, err)
			return nil, nil, false
		}
		return actor, r, true
	}
	envelope, err := caapi.ReadSLHProofV1Envelope(r, selected.SLHProofV1Policy())
	if err != nil {
		render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
			"SLH administrative proof envelope is invalid"))
		return nil, nil, false
	}
	target.Request = envelope.Request
	actor, err := selected.AuthorizeAdminWithSLHProofV1(r.Context(),
		slhProofAdminInput(envelope), target)
	if err != nil {
		render.Error(w, r, err)
		return nil, nil, false
	}
	if r.Body != nil {
		if err := r.Body.Close(); err != nil {
			render.Error(w, r, admin.NewError(admin.ErrorBadRequestType,
				"SLH administrative request cannot be closed"))
			return nil, nil, false
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(envelope.Request))
	r.ContentLength = int64(len(envelope.Request))
	r.Header.Set("Content-Type", "application/json")
	return actor, r, true
}
