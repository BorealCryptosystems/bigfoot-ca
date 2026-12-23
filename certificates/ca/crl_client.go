// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// CRLWithContext downloads the complete DER from the configured CA. The
// caller must verify signer, scope, freshness and serial before using it.
func (c *Client) CRLWithContext(ctx context.Context) ([]byte, error) {
	if ctx == nil || c == nil || c.client == nil || c.endpoint == nil || c.endpoint.Scheme != "https" {
		return nil, errors.New("an HTTPS CA is required")
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: "/crl"})
	transport := *c.client.Client
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	bounded := uaClient{Client: &transport}
	response, err := bounded.GetWithContext(ctx, u.String())
	if err != nil {
		return nil, clientError(err)
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || response.StatusCode != http.StatusOK || media != "application/pkix-crl" || len(response.Header.Values("Content-Type")) != 1 {
		return nil, errors.New("invalid CA CRL response")
	}
	return readLimitedClientBody(response.Body, composite.MaxCompositeCRLDERBytes)
}
