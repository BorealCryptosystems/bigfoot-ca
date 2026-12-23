// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// IntermediatesWithContext reads the configured issuer-first chain in JSON
// or PEM form. The TLS trust store is independent of the caller's CA anchors.
// The result does not attest revocation status.
func (c *Client) IntermediatesWithContext(ctx context.Context, roots []*x509.Certificate, pemFormat bool) (*api.IntermediatesResponse, error) {
	if ctx == nil || c == nil || c.client == nil || c.endpoint == nil || c.endpoint.Scheme != "https" || len(roots) == 0 {
		return nil, errors.New("an HTTPS CA and trusted issuer roots are required")
	}
	data, err := c.caBundle(ctx, "/intermediates", pemFormat)
	if err != nil {
		return nil, err
	}
	return verifyIntermediateResponse(data, roots, pemFormat, time.Now())
}

// RootsBundleWithContext reads the configured CA roots from /roots (JSON) or
// /roots.pem (PEM). It preserves the wire order and DER, but does not establish
// trust in the downloaded CA certificates. The TLS root is configured separately.
func (c *Client) RootsBundleWithContext(ctx context.Context, pemFormat bool) (*api.RootsResponse, error) {
	data, err := c.caBundle(ctx, "/roots", pemFormat)
	if err != nil {
		return nil, err
	}
	certs, err := parseCABundle(data, pemFormat)
	if err != nil {
		return nil, err
	}
	return &api.RootsResponse{Certificates: certs}, nil
}

// FederationBundleWithContext reads the CA certificates advertised by the
// federation. Each trust decision is left to the caller.
func (c *Client) FederationBundleWithContext(ctx context.Context) (*api.FederationResponse, error) {
	data, err := c.caBundle(ctx, "/federation", false)
	if err != nil {
		return nil, err
	}
	certs, err := parseCABundle(data, false)
	if err != nil {
		return nil, err
	}
	return &api.FederationResponse{Certificates: certs}, nil
}

func (c *Client) caBundle(ctx context.Context, path string, pemFormat bool) ([]byte, error) {
	if ctx == nil || c == nil || c.client == nil || c.client.Client == nil || c.endpoint == nil || c.endpoint.Scheme != "https" {
		return nil, errors.New("an HTTPS CA and context are required")
	}
	media := "application/json"
	if pemFormat {
		path += ".pem"
		media = "application/x-pem-file"
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path})
	transport := *c.client.Client
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	bounded := uaClient{Client: &transport}
	res, err := bounded.GetWithContext(ctx, u.String())
	if err != nil {
		return nil, clientError(err)
	}
	defer res.Body.Close()
	typ, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || res.StatusCode != http.StatusOK || typ != media || len(res.Header.Values("Content-Type")) != 1 {
		return nil, errors.New("invalid CA certificate response")
	}
	return readLimitedClientBody(res.Body, 2*composite.MaxTransportPEMBundleBytes)
}

func verifyIntermediateResponse(data []byte, roots []*x509.Certificate, pemFormat bool, now time.Time) (*api.IntermediatesResponse, error) {
	certs, err := parseCABundle(data, pemFormat)
	if err != nil {
		return nil, err
	}
	if len(certs) > composite.MaxTransportCertificates {
		return nil, errors.New("intermediate chain too long")
	}
	path := make([][]byte, len(certs))
	for i := range certs {
		path[i] = certs[i].Raw
	}
	root, err := composite.VerifyKEMIssuerChain(path, roots, now)
	if err != nil || bytes.Equal(root, path[len(path)-1]) {
		return nil, errors.New("untrusted or incomplete intermediate chain")
	}
	return &api.IntermediatesResponse{Certificates: certs}, nil
}

func parseCABundle(data []byte, pemFormat bool) ([]api.Certificate, error) {
	var records []string
	if pemFormat {
		records = []string{string(data)}
	} else {
		var payload map[string][]string
		if rejectDuplicateACMEJSONFields(data, acmeUnknownObject) != nil || json.Unmarshal(data, &payload) != nil || len(payload) != 1 {
			return nil, errors.New("invalid CA bundle JSON")
		}
		records = payload["crts"]
	}
	var certs []api.Certificate
	seen := make(map[string]bool)
	for _, record := range records {
		raw := bytes.TrimSpace([]byte(record))
		for {
			block, rest := pem.Decode(raw)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(raw[:len(raw)-len(rest)], []byte("-----BEGIN")) != 1 {
				return nil, errors.New("invalid CA bundle PEM")
			}
			crt, err := x509.ParseCertificate(block.Bytes)
			if err != nil || !crt.IsCA || !crt.BasicConstraintsValid || crt.KeyUsage&x509.KeyUsageCertSign == 0 {
				return nil, errors.New("invalid CA certificate")
			}
			if seen[string(crt.Raw)] {
				return nil, errors.New("repeated CA certificate")
			}
			seen[string(crt.Raw)] = true
			certs = append(certs, api.Certificate{Certificate: crt})
			raw = bytes.TrimSpace(rest)
			if len(raw) == 0 {
				break
			}
			if !pemFormat {
				return nil, errors.New("multiple certificates in one JSON entry")
			}
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("empty CA bundle")
	}
	return certs, nil
}
