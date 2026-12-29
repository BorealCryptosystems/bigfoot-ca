// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package truststate

import (
	"crypto/x509"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// GenerationPublicTransport pins the existing public distribution endpoints.
// Prefixes identify a family; the selected log number is appended by its
// reader. CRLURL is an exact resource URL. TransportRootsDER authenticates
// HTTPS and is separate from the certificate validation roots. Parsing these
// fields does not check the CA's C2SP extension or authenticate a response;
// those checks remain mandatory in the public transport consumer.
type GenerationPublicTransport struct {
	CAPrefixURL       string
	MirrorPrefixURL   string
	CRLURL            string
	TransportRootsDER [][]byte
}

func (public GenerationPublicTransport) validate(document TrustGenerationV1) error {
	if document.Mode != certificate.TrustPKIX || document.Revocation != "crl" ||
		!generationHTTPSURL(public.CAPrefixURL, true) || !generationHTTPSURL(public.MirrorPrefixURL, true) ||
		!generationHTTPSURL(public.CRLURL, false) || public.CAPrefixURL == public.MirrorPrefixURL ||
		len(public.TransportRootsDER) == 0 || len(public.TransportRootsDER) > document.MaxChainCertificates {
		return ErrState
	}
	remaining := document.MaxChainBytes
	for _, der := range public.TransportRootsDER {
		if len(der) == 0 || len(der) > remaining {
			return ErrLimit
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			return ErrState
		}
		remaining -= len(der)
	}
	return nil
}

func generationHTTPSURL(value string, prefix bool) bool {
	if len(value) == 0 || len(value) > 2048 {
		return false
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" ||
		u.String() != value || strings.Contains(value, "#") ||
		u.Path != "" && (path.Clean(u.Path) != u.Path || strings.HasSuffix(u.Path, "/")) ||
		u.Hostname() != strings.ToLower(u.Hostname()) || strings.HasSuffix(u.Hostname(), ".") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 || n == 443 || strconv.Itoa(n) != port {
			return false
		}
	}
	return prefix || u.Path != ""
}
