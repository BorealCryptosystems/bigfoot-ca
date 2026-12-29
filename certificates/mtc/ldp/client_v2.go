// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"context"
	"errors"
	"io"
	"net/http"
)

// FetchV2 makes one bounded read against an exact approved endpoint. The caller
// owns the overall deadline across endpoints and must authenticate the result.
// A 503 lag declaration is unauthenticated; it never advances the local head.
// The method neither signs nor retries, follows redirects or probes version 1.
func (client *Client) FetchV2(ctx context.Context, baseURI string, query RequestV2) (result ResponseV2, err error) {
	if client == nil || ctx == nil {
		return result, ErrRetrieval
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if _, approved := client.allowedURIs[baseURI]; !approved {
		return result, ErrRetrieval
	}
	endpoint, err := RequestURLV2(baseURI, client.policy.MaxURIBytes, query)
	if err != nil {
		return result, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return result, errors.Join(ErrRetrieval, err)
	}
	request.Header.Set("Accept", "application/octet-stream")
	response, err := client.http.Do(request)
	if err != nil {
		return result, errors.Join(ErrRetrieval, err)
	}
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil {
			result = ResponseV2{}
			err = errors.Join(err, ErrRetrieval, closeErr)
		}
	}()
	if response.Header.Get("Content-Encoding") != "" {
		return result, ErrRetrieval
	}
	if response.StatusCode == http.StatusServiceUnavailable {
		body, err := io.ReadAll(io.LimitReader(response.Body, 65))
		if err != nil {
			return result, errors.Join(ErrRetrieval, err)
		}
		if string(body) == ErrServerBehind.Error()+"\n" {
			return result, ErrServerBehind
		}
		return result, ErrRetrieval
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/octet-stream" {
		return result, ErrRetrieval
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(client.policy.MaxResponseBytes)+1))
	if err != nil {
		return result, errors.Join(ErrRetrieval, err)
	}
	if len(body) > client.policy.MaxResponseBytes {
		return result, ErrLimit
	}
	return ParseResponseV2(body, Limits{MaxResponseBytes: client.policy.MaxResponseBytes,
		MaxLandmarkBytes: client.policy.MaxLandmarkBytes, MaxCheckpointBytes: client.policy.MaxResponseBytes,
		MaxProofs: client.policy.MaxProofs, MaxHashesPerProof: client.policy.MaxHashesPerProof, MaxSignatures: client.policy.MaxSignatures})
}
