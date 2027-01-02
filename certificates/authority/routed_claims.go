// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// The provisioner authorizer verifies the compact token first. Read only that same
// authenticated payload, without accepting a second spelling of a claim.
func signedObject(data []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, registry.ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, registry.ErrInvalid
	}
	fields := make(map[string]json.RawMessage)
	seen := make(map[string]bool)
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		folded := strings.ToLower(name)
		if err != nil || !ok || seen[folded] {
			return nil, registry.ErrInvalid
		}
		for _, key := range []string{"issuerGeneration", "population", "cnf", "x5rt#S256", "sub", "iss", "jti", "step", "aud", "exp", "iat", "nbf", "operation", "csr_sha256", "alg", "x5cInsecure"} {
			if strings.EqualFold(key, name) && key != name {
				return nil, registry.ErrInvalid
			}
		}
		seen[folded] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, registry.ErrInvalid
		}
		fields[name] = value
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return nil, registry.ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, registry.ErrInvalid
	}
	return fields, nil
}

func nativeDigest(domain string, values ...any) (registry.Digest, error) {
	encoded, err := json.Marshal(values)
	if err != nil {
		return registry.Digest{}, registry.ErrInvalid
	}
	return sha256.Sum256(append([]byte("bigfoot/native/"+domain+"\x00"), encoded...)), nil
}

// X5C authorizes only the locally fixed issuer. Reject even a null selector
// or a noncanonical claim name instead of silently ignoring signed intent.
// The caller has already authenticated this bounded compact token.
func validateFixedX5CClaims(token string) error {
	_, rest, ok := strings.Cut(token, ".")
	payload, sig, last := strings.Cut(rest, ".")
	if !ok || !last || sig == "" || strings.Contains(sig, ".") {
		return registry.ErrInvalid
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil || base64.RawURLEncoding.EncodeToString(data) != payload {
		return registry.ErrInvalid
	}
	fields, err := signedObject(data)
	if err != nil {
		return err
	}
	if fields["issuerGeneration"] != nil || fields["population"] != nil {
		return registry.ErrInvalid
	}
	return nil
}

func nativeSelection(p *provisioner.JWK, token string, selector, group []string, csr []byte, opts provisioner.SignOptions) (registry.Selection, string, error) {
	var empty registry.Selection
	_, rest, ok := strings.Cut(token, ".")
	payload, sig, last := strings.Cut(rest, ".")
	if !ok || !last || sig == "" || strings.Contains(sig, ".") {
		return empty, "", registry.ErrInvalid
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil || base64.RawURLEncoding.EncodeToString(data) != payload {
		return empty, "", registry.ErrInvalid
	}
	fields, err := signedObject(data)
	if err != nil {
		return empty, "", err
	}
	var subject, issuer, jti string
	if json.Unmarshal(fields["sub"], &subject) != nil || subject == "" ||
		json.Unmarshal(fields["iss"], &issuer) != nil || issuer != p.GetName() ||
		json.Unmarshal(fields["jti"], &jti) != nil || jti == "" {
		return empty, "", registry.ErrInvalid
	}
	req := registry.Selection{
		Protocol: registry.Native, Provisioner: p.GetID(),
		CSRHash: sha256.Sum256(csr), Selector: selector, GroupSelector: group,
	}
	if raw, ok := fields["issuerGeneration"]; ok {
		var id string
		if json.Unmarshal(raw, &id) != nil || id == "" {
			return empty, "", registry.ErrInvalid
		}
		req.SignedSelector = []string{id}
	}
	if raw, ok := fields["population"]; ok {
		var name string
		if json.Unmarshal(raw, &name) != nil || !registry.ValidGroupName(name) {
			return empty, "", registry.ErrInvalid
		}
		req.SignedGroupSelector = []string{name}
	}
	if raw, ok := fields["cnf"]; ok {
		cnf, err := signedObject(raw)
		var value string
		if err != nil || json.Unmarshal(cnf["x5rt#S256"], &value) != nil ||
			value != base64.RawURLEncoding.EncodeToString(req.CSRHash[:]) {
			return empty, "", registry.ErrInvalid
		}
		req.SignedCSRHash = req.CSRHash
	}
	req.Principal, err = nativeDigest("principal", req.Provisioner, subject)
	if err != nil {
		return empty, "", err
	}
	req.Intent, err = nativeDigest("intent", req.Provisioner, jti)
	if err != nil {
		return empty, "", err
	}
	if group != nil || req.SignedGroupSelector != nil {
		if len(group) != 1 || len(req.SignedGroupSelector) != 1 || group[0] != req.SignedGroupSelector[0] ||
			req.SignedCSRHash != req.CSRHash {
			return empty, "", registry.ErrConflict
		}
		req.RequestHash, err = nativeDigest("group-request", req.Principal, selector, group, req.CSRHash, opts.NotBefore, opts.NotAfter, opts.TemplateData)
	} else {
		// Keep the original request digest when no group is selected.
		req.RequestHash, err = nativeDigest("request", req.Principal, selector, req.CSRHash, opts.NotBefore, opts.NotAfter, opts.TemplateData)
	}
	return req, jti, err
}
