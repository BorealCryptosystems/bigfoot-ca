// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/tls"
	"errors"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// ValidateCRLPublicationURL validates an operator-selected complete URL before
// any request or mutation. The location must be a signed distribution point of
// the verified target. No discovery, normalization or network access occurs.
func ValidateCRLPublicationURL(location string, target *composite.RevocationTarget) error {
	u, err := url.Parse(location)
	if err != nil || len(location) > 2048 || !target.AllowsDistributionPoint(location) ||
		u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.Contains(location, "#") || strings.ContainsAny(location, "\\\r\n\t ") ||
		!strings.HasPrefix(u.Path, "/") || strings.HasSuffix(u.Host, ":") {
		return errors.New("select an explicit HTTP(S) CRL URL matching the verified target distribution point")
	}
	return nil
}

// CheckCRLPublicationWithContext reads the exact Client endpoint, not /crl.
// The caller selects that complete URL explicitly and owns target and minimum.
// Only public data is sent: no identity, cookie, redirect or application retry.
// HTTP is permitted because the returned list must pass signature, issuer,
// scope, freshness and optional minimum-number checks. Absence only describes
// this snapshot; it is never proof that no revocation decision was recorded.
func (c *Client) CheckCRLPublicationWithContext(ctx context.Context, target *composite.RevocationTarget, minimum *big.Int) (*composite.Publication, error) {
	if ctx == nil || c == nil || c.endpoint == nil || c.client == nil || c.client.Client == nil {
		return nil, errors.New("a CRL publication client and context are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	location := c.endpoint.String()
	if err := ValidateCRLPublicationURL(location, target); err != nil {
		return nil, err
	}
	if minimum != nil && (minimum.Sign() < 0 || minimum.BitLen() > 159) {
		return nil, errors.New("invalid minimum CRL number")
	}
	client, err := c.publicationClient()
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/pkix-crl")
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		return nil, clientError(err)
	}
	data, readErr := readLimitedClientBody(response.Body, composite.MaxCompositeCRLDERBytes)
	if err := errors.Join(readErr, response.Body.Close()); err != nil {
		return nil, err
	}
	defer clear(data)
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/pkix-crl" || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.StatusCode != http.StatusOK {
		return nil, errors.New("invalid CRL publication response")
	}
	result, err := target.CheckPublication(data, time.Now(), minimum)
	if err != nil || result.DistributionPoint != location {
		return nil, errors.New("unverified, stale, rolled back or out-of-scope CRL")
	}
	return result, nil
}

func (c *Client) publicationClient() (*http.Client, error) {
	transport, ok := c.client.Client.Transport.(*http.Transport)
	if !ok || transport.DialTLS != nil || transport.DialTLSContext != nil {
		return nil, errors.New("unsupported public CRL transport")
	}
	owned := transport.Clone()
	if owned.TLSClientConfig == nil {
		owned.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if owned.TLSClientConfig.InsecureSkipVerify {
		return nil, errors.New("public CRL HTTPS requires server verification")
	}
	owned.TLSClientConfig.Certificates = nil
	owned.TLSClientConfig.GetClientCertificate = nil
	owned.TLSClientConfig.ClientSessionCache = nil
	client := *c.client.Client
	client.Transport = owned
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if client.Timeout <= 0 {
		client.Timeout = 300 * time.Second
	}
	return &client, nil
}
