// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type slhRenewAuthority interface {
	SLHX509Profile() (string, bool)
	MaxCompositeLifecycleBytes() int64
}

func renewSLHIfSelected(w http.ResponseWriter, r *http.Request) bool {
	a := mustAuthority(r.Context())
	renewer, ok := a.(slhRenewAuthority)
	if !ok {
		return false
	}
	if _, selected := renewer.SLHX509Profile(); selected {
		render.Error(w, r, errs.BadRequest("SLH proof v1 is required"))
		return true
	}
	if !slhLifecycleRequestProbe(r, renewer.MaxCompositeLifecycleBytes()) {
		return false
	}
	render.Error(w, r, errs.Unauthorized("legacy SLH renewal proof is unavailable"))
	return true
}

// slhLifecycleRequestProbe identifies an obsolete SLH bearer for refusal.
// An anonymous body is left unread: the inherited route rejects the missing
// peer certificate before it examines that body.
func slhLifecycleRequestProbe(r *http.Request, limit int64) bool {
	if r == nil || limit <= 0 {
		return false
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) != 0 {
		return false
	}
	if authorization := r.Header.Get(authorizationHeader); authorization != "" {
		if !strings.HasPrefix(authorization, bearerScheme+" ") {
			return false
		}
		return slhLifecycleTokenProbe(
			strings.TrimPrefix(authorization, bearerScheme+" "), limit)
	}
	return false
}

func slhLifecycleTokenProbe(token string, limit int64) bool {
	if token == "" || limit <= 0 {
		return false
	}
	firstDot := strings.IndexByte(token, '.')
	if firstDot <= 0 || firstDot > http.DefaultMaxHeaderBytes {
		return false
	}
	protected, err := base64.RawURLEncoding.Strict().DecodeString(token[:firstDot])
	if err != nil {
		return false
	}
	var header struct {
		Algorithm string   `json:"alg"`
		Chain     []string `json:"x5cInsecure"`
	}
	if json.Unmarshal(protected, &header) != nil {
		return false
	}
	for _, profile := range slhdsa.Profiles() {
		algorithm, err := jose.SLHSignatureAlgorithm(profile)
		if err == nil && header.Algorithm == string(algorithm) {
			return true
		}
	}
	if len(header.Chain) == 0 ||
		base64.StdEncoding.DecodedLen(len(header.Chain[0])) > config.MaxConfigurationFileSize {
		return false
	}
	leafDER, err := base64.StdEncoding.Strict().DecodeString(header.Chain[0])
	if err != nil {
		return false
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return false
	}
	_, err = slhdsa.ParseSPKI(leaf.RawSubjectPublicKeyInfo)
	return err == nil
}
