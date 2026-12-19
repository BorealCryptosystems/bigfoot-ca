// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// ACMERenewalInfo contains the server's suggested window, the next check
// interval and an optional validated HTTPS explanation URL for display.
// Callers choose a renewal time and retain their own failure backoff. Manual
// renewal is not prevented by the suggestion.
type ACMERenewalInfo struct {
	SuggestedWindow struct {
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	} `json:"suggestedWindow"`
	ExplanationURL string        `json:"explanationURL,omitempty"`
	RetryAfter     time.Duration `json:"-"`
}

// GetRenewalInfo fetches RFC 9773 information for an unexpired certificate.
// The advertised resource must stay on the directory or an explicitly
// approved additional HTTPS origin.
func (c *ACMEClient) GetRenewalInfo(ctx context.Context,
	cert *x509.Certificate,
) (*ACMERenewalInfo, error) {
	if c == nil || c.client == nil || c.dir == nil || c.dir.RenewalInfo == "" ||
		ctx == nil || cert == nil || !time.Now().Before(cert.NotAfter) {
		return nil, errors.New("ACME renewal information is unavailable")
	}
	identifier, err := acme.ARIIdentifier(cert)
	if err != nil {
		return nil, err
	}
	endpoint, err := renewalInfoURL(c.dirLoc, c.dir.RenewalInfo, identifier,
		c.allowedOrigins...)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", UserAgent)
	enforceRequestID(request)
	response, err := c.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ACME renewal information status %d", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil, errors.New("invalid ACME renewal content type")
	}
	data, err := readLimitedClientBody(response.Body, 4096)
	if err != nil {
		return nil, err
	}
	var info ACMERenewalInfo
	if err := json.Unmarshal(data, &info); err != nil ||
		info.SuggestedWindow.Start.IsZero() ||
		info.SuggestedWindow.End.IsZero() ||
		!info.SuggestedWindow.Start.Before(info.SuggestedWindow.End) {
		return nil, errors.New("invalid ACME renewal information")
	}
	if info.ExplanationURL != "" {
		info.ExplanationURL, err = validatedExplanationURL(info.ExplanationURL)
		if err != nil {
			return nil, errors.New("invalid ACME renewal explanation URL")
		}
	}
	retryAfter := response.Header.Get("Retry-After")
	seconds, err := strconv.ParseInt(retryAfter, 10, 64)
	if err == nil && seconds >= 1 && seconds <= 24*60*60 {
		info.RetryAfter = time.Duration(seconds) * time.Second
	} else if when, parseErr := http.ParseTime(retryAfter); parseErr == nil {
		info.RetryAfter = time.Until(when)
	}
	if info.RetryAfter < time.Second || info.RetryAfter > 24*time.Hour {
		return nil, errors.New("invalid ACME renewal Retry-After")
	}
	return &info, nil
}

func renewalInfoURL(directory, resource, identifier string,
	allowedOrigins ...string,
) (string, error) {
	dir, dirErr := url.Parse(directory)
	base, baseErr := url.Parse(resource)
	if dirErr != nil || baseErr != nil ||
		!validACMEDirectorySyntax(directory) ||
		!validExactACMEURLSyntax(resource, false) ||
		dir.RawQuery != "" || base.RawQuery != "" ||
		dir.ForceQuery || base.ForceQuery {
		return "", errors.New("ACME renewal resource is outside the directory")
	}
	approved := sameACMEURLOrigin(dir, base)
	for _, origin := range allowedOrigins {
		if validateACMEResourceURL(origin, resource) == nil {
			approved = true
			break
		}
	}
	if !approved {
		return "", errors.New("ACME renewal resource is outside approved origins")
	}
	if _, _, err := acme.ParseARIIdentifier(identifier); err != nil {
		return "", err
	}
	endpoint := resource + "/" + identifier
	if !validACMEResourceSyntax(endpoint) {
		return "", errors.New("invalid ACME renewal resource URL")
	}
	return endpoint, nil
}

// validatedExplanationURL returns a printable HTTPS URL for operator display.
// The client never follows this optional advisory link.
func validatedExplanationURL(raw string) (string, error) {
	if strings.IndexFunc(raw, func(r rune) bool {
		return unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) ||
			unicode.Is(unicode.Zp, r)
	}) >= 0 {
		return "", errors.New("control character in URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.Opaque != "" || parsed.User != nil {
		return "", errors.New("invalid HTTPS URL")
	}
	return parsed.String(), nil
}
