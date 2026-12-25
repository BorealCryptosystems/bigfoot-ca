// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// Only flat public references and counters are accepted. No paths, DER,
// signer parameters, grant flags or nested objects are part of the input.
const issuerCommandLimit = 4096

type issuerFields map[string]json.RawMessage

func readIssuerFields(r *http.Request, names ...string) (issuerFields, error) {
	if r.Body == nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return nil, registry.ErrInvalid
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, issuerCommandLimit+1))
	if err != nil {
		return nil, registry.ErrInvalid
	}
	if len(body) > issuerCommandLimit {
		return nil, &http.MaxBytesError{Limit: issuerCommandLimit}
	}
	if !utf8.Valid(body) {
		return nil, registry.ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if v, err := dec.Token(); err != nil || v != json.Delim('{') {
		return nil, registry.ErrInvalid
	}
	fields := make(issuerFields)
	for dec.More() {
		k, err := dec.Token()
		name, ok := k.(string)
		if err != nil || !ok || fields[name] != nil {
			return nil, registry.ErrInvalid
		}
		allowed := false
		for _, key := range names {
			if name == key {
				allowed = true
				break
			}
		}
		var raw json.RawMessage
		if !allowed || dec.Decode(&raw) != nil || len(raw) == 0 || raw[0] != '"' && (raw[0] < '0' || raw[0] > '9') {
			return nil, registry.ErrInvalid
		}
		fields[name] = raw
	}
	if v, err := dec.Token(); err != nil || v != json.Delim('}') {
		return nil, registry.ErrInvalid
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, registry.ErrInvalid
	}
	return fields, nil
}

func canonicalAdminID(value string) uuid.UUID {
	id, err := uuid.Parse(value)
	if err != nil || id.String() != value {
		return uuid.Nil
	}
	return id
}

func (f issuerFields) id(name string) uuid.UUID {
	var v string
	if json.Unmarshal(f[name], &v) != nil {
		return uuid.Nil
	}
	return canonicalAdminID(v)
}

func (f issuerFields) digest(name string) registry.Digest {
	var out registry.Digest
	var s string
	if json.Unmarshal(f[name], &s) != nil || len(s) != 64 || strings.ToLower(s) != s {
		return out
	}
	if _, err := hex.Decode(out[:], []byte(s)); err != nil {
		return registry.Digest{}
	}
	return out
}

func (f issuerFields) number(name string) (uint64, bool) {
	v, err := strconv.ParseUint(string(f[name]), 10, 63)
	if err != nil {
		return 0, false
	}
	return v, true
}

type activatedCleanup struct{ revision registry.Revision }

func (*activatedCleanup) Error() string {
	return "issuer revision activated, previous catalog cleanup failed"
}

func issuerFailure(w http.ResponseWriter, r *http.Request, err error) {
	var cleanup *activatedCleanup
	if errors.As(err, &cleanup) {
		render.JSONStatus(w, r, map[string]any{
			"status": http.StatusServiceUnavailable, "outcome": "activated", "message": cleanup.Error(),
			"revision": cleanup.revision.Number, "candidate": hex.EncodeToString(cleanup.revision.Candidate[:]),
		}, http.StatusServiceUnavailable)
		return
	}
	code := http.StatusServiceUnavailable
	var large *http.MaxBytesError
	switch {
	case errors.As(err, &large):
		code = http.StatusRequestEntityTooLarge
	case errors.Is(err, authority.ErrIssuerPermission):
		code = http.StatusForbidden
	case errors.Is(err, registry.ErrMissing):
		code = http.StatusNotFound
	case errors.Is(err, registry.ErrConflict):
		code = http.StatusConflict
	case errors.Is(err, registry.ErrInvalid):
		code = http.StatusBadRequest
	}
	detail := map[string]any{"status": code, "message": http.StatusText(code)}
	if code == http.StatusServiceUnavailable && r.Method == http.MethodPost {
		detail["outcome"] = "unknown"
	}
	render.JSONStatus(w, r, detail, code)
}

type issuerEndpoint func(*authority.IssuerAdministration, *http.Request) (any, error)

func issuerHandler(call issuerEndpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		owner, ok := mustAuthority(r.Context()).(interface {
			IssuerAdministration() *authority.IssuerAdministration
		})
		if !ok || owner.IssuerAdministration() == nil {
			issuerFailure(w, r, authority.ErrIssuerPermission)
			return
		}
		if r.Method == http.MethodGet && (r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.URL.RawQuery) > issuerCommandLimit) {
			issuerFailure(w, r, registry.ErrInvalid)
			return
		}
		result, err := call(owner.IssuerAdministration(), r)
		if err != nil {
			issuerFailure(w, r, err)
			return
		}
		render.JSON(w, r, result)
	}
}

func issuerCurrent(m *authority.IssuerAdministration, r *http.Request) (any, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery {
		return nil, registry.ErrInvalid
	}
	var generation uuid.UUID
	if len(query) != 0 {
		generation = canonicalAdminID(query.Get("generation"))
		if len(query) != 1 || len(query["generation"]) != 1 || generation == uuid.Nil {
			return nil, registry.ErrInvalid
		}
	}
	a, ok := mustAuthority(r.Context()).(*authority.Authority)
	if !ok {
		return nil, authority.ErrIssuerPermission
	}
	return a.CurrentIssuerRevision(r.Context(), generation)
}

func issuerChange(activate bool) issuerEndpoint {
	return func(m *authority.IssuerAdministration, r *http.Request) (any, error) {
		f, err := readIssuerFields(r, "authority", "epoch", "expectedRevision", "candidate")
		if err != nil {
			return nil, err
		}
		in := authority.RevisionSelection{Authority: f.id("authority"), Candidate: f.digest("candidate")}
		in.Epoch, _ = f.number("epoch")
		in.Expected, _ = f.number("expectedRevision")
		if in.Authority == uuid.Nil || in.Epoch == 0 || in.Expected == 0 || in.Candidate == (registry.Digest{}) {
			return nil, registry.ErrInvalid
		}
		if !activate {
			a, ok := mustAuthority(r.Context()).(*authority.Authority)
			if !ok {
				return nil, authority.ErrIssuerPermission
			}
			return a.PreviewIssuerRevision(r.Context(), in)
		}
		status, err := m.Activate(r.Context(), in)
		if err != nil && status.Revision.Number != 0 {
			return nil, &activatedCleanup{revision: status.Revision}
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"revision": status.Revision.Number, "candidate": hex.EncodeToString(status.Revision.Candidate[:])}, nil
	}
}

func declareSubject(m *authority.IssuerAdministration, r *http.Request) (any, error) {
	f, err := readIssuerFields(r, "id", "authority", "epoch", "revision", "issuanceId", "keySHA256", "componentSHA256", "keyVersion")
	if err != nil {
		return nil, err
	}
	in := authority.SubjectIncident{
		ID: f.id("id"), Authority: f.id("authority"), Issuance: f.id("issuanceId"),
		Key: f.digest("keySHA256"), Component: f.digest("componentSHA256"),
	}
	var versionOK bool
	in.Epoch, _ = f.number("epoch")
	in.Revision, _ = f.number("revision")
	in.KeyVersion, versionOK = f.number("keyVersion")
	if !versionOK || in.Authority == uuid.Nil || in.Issuance == uuid.Nil || in.ID == uuid.Nil || in.Epoch == 0 || in.Revision == 0 ||
		in.Key == (registry.Digest{}) || f["componentSHA256"] != nil && in.Component == (registry.Digest{}) {
		return nil, registry.ErrInvalid
	}
	if err = m.DeclareSubject(r.Context(), in); err != nil {
		return nil, err
	}
	return map[string]any{"id": in.ID, "recorded": true}, nil
}

func keyImpact(m *authority.IssuerAdministration, r *http.Request) (any, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	id := canonicalAdminID(chi.URLParam(r, "id"))
	issuance := canonicalAdminID(q.Get("issuanceId"))
	if err != nil || id == uuid.Nil || issuance == uuid.Nil || len(q["issuanceId"]) != 1 ||
		len(q) > 1 && (len(q) != 2 || len(q["cursor"]) != 1 || q.Get("cursor") == "") {
		return nil, registry.ErrInvalid
	}
	return m.Impact(r.Context(), id, issuance, q.Get("cursor"))
}

func issuanceStatus(m *authority.IssuerAdministration, r *http.Request) (any, error) {
	id := canonicalAdminID(chi.URLParam(r, "id"))
	if id == uuid.Nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return nil, registry.ErrInvalid
	}
	return m.Status(r.Context(), id)
}
