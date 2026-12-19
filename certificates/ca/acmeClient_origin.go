// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// ACMEOrderCreationUncertainError means newOrder may have reached the server.
// OrderURL is populated only for a unique validated Location and may be
// recorded for authenticated inspection without treating the order as valid.
type ACMEOrderCreationUncertainError struct {
	OrderURL string
	cause    error
}

func (*ACMEOrderCreationUncertainError) Error() string {
	return "ACME newOrder outcome is uncertain"
}

func (e *ACMEOrderCreationUncertainError) Unwrap() error {
	return e.cause
}

// ACMEMutationOutcomeUncertainError means a signed mutation may have reached
// the server, but its result cannot be inferred from the received response.
type ACMEMutationOutcomeUncertainError struct {
	cause error
}

func (*ACMEMutationOutcomeUncertainError) Error() string {
	return "ACME signed POST outcome is unknown"
}

func (e *ACMEMutationOutcomeUncertainError) Unwrap() error {
	return e.cause
}

// validateACMEResourceURL keeps a signed request on an explicitly selected
// origin. The exact URL string, including its query, remains the JWS URL.
func validateACMEResourceURL(directoryURL, resourceURL string) error {
	directory, err := url.Parse(directoryURL)
	if err != nil || !validACMEURL(directory) {
		return errors.New("invalid ACME directory URL")
	}
	resource, err := url.Parse(resourceURL)
	if err != nil || !validACMEURL(resource) ||
		!sameACMEURLOrigin(directory, resource) {
		return errors.New("ACME resource URL is outside the directory origin")
	}
	return nil
}

// validACMEResourceSyntax ensures the URL signed in a JWS is the same string
// used by net/http, without hidden controls or backslash path separators
// after percent decoding.
func validACMEResourceSyntax(candidate string) bool {
	return validExactACMEURLSyntax(candidate, true)
}

// The directory may live at the origin root, which has an empty parsed path.
func validACMEDirectorySyntax(candidate string) bool {
	return validExactACMEURLSyntax(candidate, false)
}

func validExactACMEURLSyntax(candidate string, requirePath bool) bool {
	if len(candidate) == 0 || len(candidate) > maxGenericACMEURLBytes ||
		!strings.HasPrefix(candidate, "https://") ||
		!isPrintableASCIIACMEURL(candidate) || strings.ContainsAny(candidate, " \\<>\"#") {
		return false
	}
	// net/url decodes the authority. Inspect its original bytes so an escaped
	// separator cannot become part of a signed request's host identity.
	authority := candidate[len("https://"):]
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	if strings.Contains(authority, "%") {
		return false
	}
	parsed, err := url.Parse(candidate)
	if err != nil || !validACMEURL(parsed) || parsed.Scheme != "https" ||
		parsed.Hostname() == "" || parsed.String() != candidate ||
		requirePath && parsed.Path == "" ||
		strings.HasSuffix(parsed.Host, ":") ||
		!isPrintableASCIIACMEURL(parsed.Host) ||
		strings.Contains(parsed.Host, "%") || acmeURLPort(parsed) == 0 ||
		(hasACMEControlByte(parsed.Path) || strings.Contains(parsed.Path, "\\")) {
		return false
	}
	decodedQuery, err := url.QueryUnescape(parsed.RawQuery)
	return err == nil && !hasACMEControlByte(decodedQuery) &&
		!strings.Contains(decodedQuery, "\\")
}

func (c *ACMEClient) resolveACMEResourceReference(baseURL, reference string) (string, error) {
	if c == nil || len(reference) == 0 || len(reference) > maxGenericACMEURLBytes ||
		!isPrintableASCIIACMEURL(reference) || strings.ContainsAny(reference, " \\<>\"#") {
		return "", errors.New("invalid ACME resource reference")
	}
	base, err := url.Parse(baseURL)
	if err != nil || !validACMEResourceSyntax(baseURL) {
		return "", errors.New("invalid ACME resource base URL")
	}
	parsed, err := url.Parse(reference)
	if err != nil {
		return "", errors.New("invalid ACME resource reference")
	}
	resolved := reference
	if !parsed.IsAbs() {
		resolved = base.ResolveReference(parsed).String()
	}
	if !validACMEResourceSyntax(resolved) || c.validateResourceURL(resolved) != nil {
		return "", errors.New("ACME resource reference is outside approved origins")
	}
	return resolved, nil
}

func isPrintableASCIIACMEURL(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '!' || value[i] > '~' {
			return false
		}
	}
	return true
}

func sameACMEURLOrigin(left, right *url.URL) bool {
	if left == nil || right == nil || left.Scheme != right.Scheme ||
		!strings.EqualFold(left.Hostname(), right.Hostname()) ||
		left.Hostname() == "" {
		return false
	}
	return acmeURLPort(left) != 0 && acmeURLPort(left) == acmeURLPort(right)
}

func acmeURLPort(value *url.URL) int {
	if value == nil {
		return 0
	}
	if value.Port() == "" {
		if value.Scheme == "https" {
			return 443
		}
		if value.Scheme == "http" {
			return 80
		}
		return 0
	}
	port, err := strconv.Atoi(value.Port())
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

func (c *ACMEClient) validateResourceURL(resourceURL string) error {
	if c == nil {
		return errors.New("ACME client is unavailable")
	}
	if c.strictResources && !validACMEResourceSyntax(resourceURL) {
		return errors.New("ACME resource URL syntax is invalid")
	}
	if validateACMEResourceURL(c.dirLoc, resourceURL) == nil {
		return nil
	}
	for _, origin := range c.allowedOrigins {
		if validateACMEResourceURL(origin, resourceURL) == nil {
			return nil
		}
	}
	return errors.New("ACME resource URL is outside the approved origins")
}

func validACMEAccountOrdersURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && validACMEURL(parsed) && parsed.Path != ""
}

func validACMEURL(value *url.URL) bool {
	return value != nil && (value.Scheme == "https" || value.Scheme == "http") &&
		value.Host != "" && value.Opaque == "" &&
		value.User == nil && value.Fragment == "" && value.RawFragment == ""
}
