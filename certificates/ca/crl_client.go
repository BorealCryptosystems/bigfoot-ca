// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

// CRLWithContext downloads the complete DER from the configured CA. The
// caller must verify signer, scope, freshness and serial before using it.
func (c *Client) CRLWithContext(ctx context.Context) ([]byte, error) {
	if ctx == nil || c == nil || c.client == nil || c.client.Client == nil || c.endpoint == nil || c.endpoint.Scheme != "https" {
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
	return readCRLResponse(response)
}
