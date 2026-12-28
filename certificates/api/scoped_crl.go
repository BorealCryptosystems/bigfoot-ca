// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
)

func scopedAuthority(r *http.Request) *authority.Authority {
	a, ok := authority.FromContext(r.Context())
	if !ok || a == nil || a.ScopedLists() == nil {
		return nil
	}
	return a
}

// ScopedCRL serves only the DER at the exact registered listener URL.
// A cache validator identifies both the bytes and their distribution point.
// No forwarded headers, query aliases or choice of a default issuer.
func ScopedCRL(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	a := scopedAuthority(r)
	if a == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.IsAbs() ||
		r.Host == "" || len(r.Host)+len(r.URL.Path) > 2048 || strings.ContainsAny(r.Host, "/?#@\\") {
		http.NotFound(w, r)
		return
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	raw := scheme + "://" + r.Host + r.URL.Path
	serveList(w, a.ScopedLists(), raw, r.Header.Get("If-None-Match"))
}

func serveList(w http.ResponseWriter, x *authority.ScopedLists, raw, validator string) {
	if x == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	der, err := x.Distribution(raw)
	if errors.Is(err, registry.ErrMissing) || errors.Is(err, registry.ErrInvalid) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	list, err := x509.ParseRevocationList(der)
	now := time.Now()
	if err != nil || now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	sum := sha256.New()
	sum.Write([]byte(raw))
	sum.Write([]byte{0})
	sum.Write(der)
	tag := "\"" + hex.EncodeToString(sum.Sum(nil)) + "\""
	w.Header().Set("ETag", tag)
	w.Header().Set("Cache-Control", "public, no-cache, must-revalidate")
	w.Header().Set("Expires", list.NextUpdate.UTC().Format(http.TimeFormat))
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if validator == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if _, err = w.Write(der); err != nil {
		return
	}
}

// Keep the bearer mandate and free-form reason out of logs. Require a
// single flat object with canonical field names and unambiguous identifiers.
func parseScopedRevoke(body io.Reader) (RevokeRequest, uuid.UUID, error) {
	var req RevokeRequest
	var id uuid.UUID
	bad := func() (RevokeRequest, uuid.UUID, error) { return RevokeRequest{}, uuid.Nil, registry.ErrInvalid }
	dec := json.NewDecoder(body)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return bad()
	}
	fields := map[string]any{"serial": &req.Serial, "issuanceId": &req.IssuanceID, "reasonCode": &req.ReasonCode,
		"reason": &req.Reason, "passive": &req.Passive, "ott": &req.OTT}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		dst := fields[name]
		if err != nil || !ok || dst == nil {
			return bad()
		}
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil || string(value) == "null" || json.Unmarshal(value, dst) != nil {
			return bad()
		}
		delete(fields, name)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return bad()
	}
	if _, err := dec.Token(); err != io.EOF || !req.Passive {
		return bad()
	}
	if fields["issuanceId"] == nil {
		v, err := uuid.Parse(req.IssuanceID)
		if err != nil || v == uuid.Nil || v.String() != req.IssuanceID {
			return bad()
		}
		id = v
	}
	if fields["serial"] == nil {
		if len(req.Serial) == 0 || len(req.Serial) > 48 {
			return bad()
		}
		n, ok := new(big.Int).SetString(req.Serial, 10)
		if !ok || n.Sign() <= 0 || n.BitLen() > 159 || n.String() != req.Serial {
			return bad()
		}
	}
	if req.Serial == "" && id == uuid.Nil || fields["ott"] == nil && req.OTT == "" {
		return bad()
	}
	return req, id, nil
}

func revokeScoped(w http.ResponseWriter, r *http.Request, a *authority.Authority) {
	w.Header().Set("Cache-Control", "no-store")
	policy := a.GetConfig().EffectiveSLHProofPolicy()
	selected, mediaErr := selectSLHProofV1MediaType(r, policy.HeaderBytes)
	if mediaErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if selected {
		if !a.GetConfig().SLHProofActive() || r.URL.RawQuery != "" ||
			len(r.Header.Values("Authorization"))+len(r.Header.Values("Bigfoot-Proof"))+len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		envelope, err := ReadSLHProofV1Envelope(r, policy)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		result, err := a.RevokeRoutedSLH(r.Context(), authority.SLHProofV1RenewRequest(envelope))
		writeScopedRevocation(w, r, result, err)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	defer clear(body)
	req, id, err := parseScopedRevoke(bytes.NewReader(body))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	o := &authority.RevokeOptions{PassiveOnly: req.Passive, ReasonCode: req.ReasonCode, Serial: req.Serial, OTT: req.OTT}
	if req.OTT == "" {
		peer, err := verifiedTLSPeer(r)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		o.MTLS = true
		o.Crt = peer
		o.VerifiedChains = r.TLS.VerifiedChains
	}
	ctx := provisioner.NewContextWithMethod(r.Context(), provisioner.RevokeMethod)
	res, err := a.RevokeScoped(ctx, id, o)
	writeScopedRevocation(w, r, res, err)
}

func writeScopedRevocation(w http.ResponseWriter, r *http.Request, res authority.RevocationResult, err error) {
	if !res.Recorded {
		switch {
		case errors.Is(err, registry.ErrInvalid):
			w.WriteHeader(http.StatusBadRequest)
		case errors.Is(err, registry.ErrMissing):
			w.WriteHeader(http.StatusNotFound)
		case errors.Is(err, registry.ErrAmbiguous), errors.Is(err, registry.ErrConflict):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, authority.ErrRevocationCredential):
			w.WriteHeader(http.StatusUnauthorized)
		case errors.Is(err, authority.ErrRevocationDenied):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	render.JSON(w, r, RevokeResponse{
		Status:     "ok",
		IssuanceID: res.Issuance.String(),
		Published:  &res.Published,
	})
}
