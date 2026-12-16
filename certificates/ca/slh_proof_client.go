// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
)

// RenewWithSLHProofV1 sends a signed, versioned proof in the request body.
// The caller owns body and the response. Both size limits are positive byte
// ceilings for encoded messages; response reading uses a sentinel byte.
// Redirects and automatic retries are forbidden: a proof has one-use replay
// state and must not be sent to another origin or consumed twice.
func (c *Client) RenewWithSLHProofV1(ctx context.Context, body []byte,
	maxRequestBytes, maxResponseBytes int64,
) (*api.SignResponse, error) {
	return c.postSLHProofV1(ctx, "/renew", body,
		maxRequestBytes, maxResponseBytes)
}

// RekeyWithSLHProofV1 sends a signed, versioned proof and a CSR in the
// request body. Size limits and replay behavior match RenewWithSLHProofV1.
func (c *Client) RekeyWithSLHProofV1(ctx context.Context, body []byte,
	maxRequestBytes, maxResponseBytes int64,
) (*api.SignResponse, error) {
	return c.postSLHProofV1(ctx, "/rekey", body,
		maxRequestBytes, maxResponseBytes)
}

// SignWithSLHProofV1 sends a CSR and X.509 proof of possession to /sign.
// The server separately authorizes the requested certificate under the X5C
// provisioner; this client method does not grant issuance rights.
func (c *Client) SignWithSLHProofV1(ctx context.Context, body []byte,
	maxRequestBytes, maxResponseBytes int64,
) (*api.SignResponse, error) {
	return c.postSLHProofV1(ctx, "/sign", body,
		maxRequestBytes, maxResponseBytes)
}

// RevokeWithSLHProofV1 sends an X.509 proof bound to a serial and revocation
// reason. A successful response is the inherited {"status":"ok"} object.
func (c *Client) RevokeWithSLHProofV1(ctx context.Context, body []byte,
	maxRequestBytes, maxResponseBytes int64,
) error {
	encoded, err := c.sendSLHProofV1(ctx, "/revoke", body,
		maxRequestBytes, maxResponseBytes, http.StatusOK)
	if err != nil {
		return err
	}
	var response struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(encoded, &response); err != nil || response.Status != "ok" {
		return errors.New("SLH proof revocation response is invalid")
	}
	return nil
}

// SSHSignWithSLHProofV1 requests an SSH certificate with an X.509 proof in
// the POST body. SSH authorization and principals remain server decisions.
func (c *Client) SSHSignWithSLHProofV1(ctx context.Context, body []byte,
	maxRequestBytes, maxResponseBytes int64,
) (*api.SSHSignResponse, error) {
	encoded, err := c.sendSLHProofV1(ctx, "/ssh/sign", body,
		maxRequestBytes, maxResponseBytes, http.StatusCreated)
	if err != nil {
		return nil, err
	}
	var signed api.SSHSignResponse
	if err := json.Unmarshal(encoded, &signed); err != nil ||
		signed.Certificate.Certificate == nil {
		return nil, errors.New("SLH proof SSH signing response is invalid")
	}
	return &signed, nil
}

func (c *Client) postSLHProofV1(ctx context.Context, path string, body []byte,
	maxRequestBytes, maxResponseBytes int64,
) (*api.SignResponse, error) {
	encoded, err := c.sendSLHProofV1(ctx, path, body,
		maxRequestBytes, maxResponseBytes, http.StatusCreated)
	if err != nil {
		return nil, err
	}
	var signed api.SignResponse
	if err := json.Unmarshal(encoded, &signed); err != nil {
		return nil, errors.New("SLH proof CA response is invalid")
	}
	return &signed, nil
}

func (c *Client) sendSLHProofV1(ctx context.Context, path string, body []byte,
	maxRequestBytes, maxResponseBytes int64, expectedStatus int,
) ([]byte, error) {
	if c == nil || c.client == nil || c.client.Client == nil ||
		c.endpoint == nil || ctx == nil || len(body) == 0 ||
		maxRequestBytes <= 0 || int64(len(body)) > maxRequestBytes ||
		maxResponseBytes <= 0 || maxResponseBytes == int64(^uint64(0)>>1) {
		return nil, errors.New("SLH proof client input is invalid")
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path})
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("SLH proof CA URL must use HTTPS")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("SLH proof request cannot be created")
	}
	request.Header.Set("Content-Type", api.SLHProofV1MediaType)
	request.Header.Set("User-Agent", UserAgent)
	enforceRequestID(request)
	httpClient := *c.client.Client
	transport, ok := httpClient.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		return nil, errors.New("SLH proof requires a TLS service transport")
	}
	isolated := transport.Clone()
	isolated.TLSClientConfig = transport.TLSClientConfig.Clone()
	isolated.TLSClientConfig.Certificates = nil
	isolated.TLSClientConfig.GetClientCertificate = nil
	httpClient.Transport = isolated
	defer isolated.CloseIdleConnections()
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("SLH proof redirect is not allowed")
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return nil, clientError(err)
	}
	defer response.Body.Close()
	encoded, err := io.ReadAll(io.LimitReader(response.Body,
		maxResponseBytes+1))
	if err != nil || int64(len(encoded)) > maxResponseBytes {
		return nil, errors.New("SLH proof response exceeds its limit or cannot be read")
	}
	if response.StatusCode != expectedStatus {
		return nil, errors.New("SLH proof CA returned an unsuccessful status")
	}
	return encoded, nil
}
