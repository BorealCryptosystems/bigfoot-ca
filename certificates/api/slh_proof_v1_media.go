// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
	"mime"
	"net/http"
	"strings"
)

// SLHProofV1MediaType is the Content-Type for versioned proof envelopes.
const SLHProofV1MediaType = "application/vnd.borealcryptosystems.bigfoot-ca-proof+json"

// SelectSLHProofV1MediaType selects the dedicated proof transport without
// reading a body. A malformed claim of this type is an error; an unrelated
// type remains with its existing route. maxHeaderBytes is an encoded byte
// limit for Content-Type values.
func SelectSLHProofV1MediaType(r *http.Request,
	maxHeaderBytes int64,
) (bool, error) {
	return selectSLHProofV1MediaType(r, maxHeaderBytes)
}

// selectSLHProofV1MediaType identifies the dedicated proof transport without
// reading a request body. A malformed or ambiguous claim of this media type
// fails closed; unrelated media types remain owned by their existing routes.
func selectSLHProofV1MediaType(r *http.Request, maxHeaderBytes int64) (bool, error) {
	if r == nil {
		return false, errors.New("SLH proof request is absent")
	}
	values := r.Header.Values("Content-Type")
	if len(values) == 0 {
		return false, nil
	}
	var candidates []string
	claimed := false
	for _, value := range values {
		for _, candidate := range splitSLHMediaValues(value) {
			candidates = append(candidates, candidate)
			claimed = claimed || claimsSLHProofV1MediaType(candidate)
		}
	}
	if !claimed {
		return false, nil
	}
	if maxHeaderBytes <= 0 {
		return false, errors.New("SLH proof header limit is invalid")
	}
	remaining := maxHeaderBytes
	for _, value := range values {
		if int64(len(value)) > remaining {
			return false, errors.New("SLH proof content type exceeds its limit")
		}
		remaining -= int64(len(value))
	}
	if len(candidates) != 1 {
		return false, errors.New("SLH proof content type is ambiguous")
	}
	raw := strings.TrimSpace(candidates[0])
	mediaType, params, err := mime.ParseMediaType(raw)
	if err != nil {
		return false, errors.New("SLH proof content type is invalid")
	}
	if !strings.EqualFold(mediaType, SLHProofV1MediaType) {
		return false, nil
	}
	if duplicateSLHMediaParameter(raw) {
		return false, errors.New("SLH proof content type parameter is duplicated")
	}
	if len(params) > 1 {
		return false, errors.New("SLH proof content type parameters are invalid")
	}
	if charset, present := params["charset"]; present &&
		!strings.EqualFold(charset, "utf-8") {
		return false, errors.New("SLH proof content type charset is invalid")
	}
	if len(params) == 1 {
		if _, present := params["charset"]; !present {
			return false, errors.New("SLH proof content type parameter is unsupported")
		}
	}
	return true, nil
}

func claimsSLHProofV1MediaType(raw string) bool {
	principal, _, _ := strings.Cut(raw, ";")
	return strings.EqualFold(strings.TrimSpace(principal), SLHProofV1MediaType)
}

func splitSLHMediaValues(raw string) []string {
	var values []string
	start := 0
	quoted := false
	escaped := false
	for index := range raw {
		if escaped {
			escaped = false
			continue
		}
		if raw[index] == '\\' && quoted {
			escaped = true
			continue
		}
		if raw[index] == '"' {
			quoted = !quoted
			continue
		}
		if raw[index] == ',' && !quoted {
			values = append(values, strings.TrimSpace(raw[start:index]))
			start = index + 1
		}
	}
	return append(values, strings.TrimSpace(raw[start:]))
}

func duplicateSLHMediaParameter(raw string) bool {
	seen := make(map[string]bool)
	start := 0
	quoted := false
	escaped := false
	for index := 0; index <= len(raw); index++ {
		if index < len(raw) {
			if escaped {
				escaped = false
				continue
			}
			if raw[index] == '\\' && quoted {
				escaped = true
				continue
			}
			if raw[index] == '"' {
				quoted = !quoted
				continue
			}
			if raw[index] != ';' || quoted {
				continue
			}
		}
		if start > 0 {
			segment := strings.TrimSpace(raw[start:index])
			name, _, present := strings.Cut(segment, "=")
			if present {
				name = strings.ToLower(strings.TrimSpace(name))
				if seen[name] {
					return true
				}
				seen[name] = true
			}
		}
		start = index + 1
	}
	return false
}
