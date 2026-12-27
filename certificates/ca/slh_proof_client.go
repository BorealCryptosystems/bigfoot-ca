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
// reason. The response retains the scoped issuance reference and publication
// observation. An explicit signed issuance ID must match the returned ID.
// Legacy authorities return status alone. Errors never cause a second POST.
func (c *Client) RevokeWithSLHProofV1(ctx context.Context, body []byte,
	maxRequestBytes, maxResponseBytes int64,
) (*api.RevokeResponse, error) {
	id, err := slhRevocationReference(body, maxRequestBytes)
	if err != nil {
		return nil, err
	}
	encoded, err := c.sendSLHProofV1(ctx, "/revoke", body,
		maxRequestBytes, maxResponseBytes, http.StatusOK)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	return readRevocationResponse(io.NopCloser(bytes.NewReader(encoded)), id)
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
	httpClient, err := c.isolatedProofClient("SLH")
	if err != nil {
		return nil, err
	}
	defer httpClient.CloseIdleConnections()
	response, err := httpClient.Do(request)
	if err != nil {
		return nil, clientError(err)
	}
	encoded, err := readSLHProofResponse(response.Body, maxResponseBytes)
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= http.StatusBadRequest {
		defer clear(encoded)
		return nil, decodeCAError(response, encoded)
	}
	if response.StatusCode != expectedStatus {
		clear(encoded)
		return nil, errors.New("SLH proof CA returned an unsuccessful status")
	}
	return encoded, nil
}

// The caller validates the positive limit, including room for a sentinel byte.
// This function owns closing the body. A partial response never becomes success;
// preserve read and close causes without including the response in diagnostics.
func readSLHProofResponse(body io.ReadCloser, limit int64) ([]byte, error) {
	encoded, readErr := io.ReadAll(io.LimitReader(body, limit+1))
	closeErr := body.Close()
	var limitErr error
	if int64(len(encoded)) > limit {
		limitErr = errors.New("SLH proof response exceeds its limit")
	}
	if err := errors.Join(readErr, closeErr, limitErr); err != nil {
		clear(encoded)
		return nil, errors.Join(errors.New("SLH proof response could not be completed; do not resubmit"), err)
	}
	return encoded, nil
}
