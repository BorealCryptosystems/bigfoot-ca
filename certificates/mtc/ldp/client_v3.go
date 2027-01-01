// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"context"
	"io"
	"net/http"
	"strings"
)

// FetchV3 makes one bounded read against an exact approved endpoint. The caller
// owns the overall deadline across endpoints and must authenticate the result.
// A 503 lag declaration is unauthenticated; it never advances the local head.
// The method neither signs nor retries, follows redirects or probes version 1.
func (client *Client) FetchV3(ctx context.Context, baseURI string, query RequestV3) (result ResponseV3, err error) {
	result, err = client.FetchObservationV3(ctx, baseURI, query)
	if err != nil {
		return ResponseV3{}, err
	}
	return result, nil
}

// FetchObservationV3 performs the same bounded read as FetchV3. If a later
// field is malformed, a completely decoded checkpoint may still be available
// for independent signature and conflict checks. Never admit a response that
// returned an error, even when the checkpoint itself authenticates.
func (client *Client) FetchObservationV3(ctx context.Context, baseURI string, query RequestV3) (result ResponseV3, err error) {
	if client == nil || ctx == nil {
		return result, ErrRetrieval
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if _, approved := client.allowedURIs[baseURI]; !approved {
		return result, ErrRetrieval
	}
	endpoint, err := RequestURLV3(baseURI, client.policy.MaxURIBytes, query)
	if err != nil {
		return result, err
	}
	body, err := client.readV3(ctx, endpoint.String(), client.policy.MaxResponseBytes)
	if err != nil {
		return result, err
	}
	return parseObservationV3(body, Limits{MaxResponseBytes: client.policy.MaxResponseBytes,
		MaxLandmarkBytes: client.policy.MaxLandmarkBytes, MaxCheckpointBytes: client.policy.MaxResponseBytes,
		MaxProofs: client.policy.MaxProofs, MaxHashesPerProof: client.policy.MaxHashesPerProof, MaxSignatures: client.policy.MaxSignatures})
}

// FetchObjectV3 retrieves a single common object under the same origin,
// cancellation and redirection rules as FetchV3.
func (client *Client) FetchObjectV3(ctx context.Context, base string, req ObjectRequest) (ObjectV3, error) {
	if client == nil || ctx == nil || req.code() == 0 {
		return ObjectV3{}, ErrRetrieval
	}
	if err := ctx.Err(); err != nil {
		return ObjectV3{}, err
	}
	if _, ok := client.allowedURIs[base]; !ok {
		return ObjectV3{}, ErrRetrieval
	}
	u, err := ParseBaseURI(base, client.policy.MaxURIBytes)
	if err != nil || !strings.HasSuffix(u.Path, "/ldp") || u.RawPath != "" {
		return ObjectV3{}, ErrEncoding
	}
	u.Path = strings.TrimSuffix(u.Path, "ldp") + req.path()
	if len(u.String()) > client.policy.MaxURIBytes {
		return ObjectV3{}, ErrLimit
	}
	body, err := client.readV3(ctx, u.String(), MaxObjectBytesV3)
	if err != nil {
		return ObjectV3{}, err
	}
	return ParseObjectV3(req, body)
}

func (client *Client) readV3(ctx context.Context, uri string, maximum int) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, ErrRetrieval
	}
	request.Header.Set("Accept", "application/octet-stream")
	response, err := client.http.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrRetrieval
	}
	body, err := readBodyV3(response, maximum)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return body, err
}

// readBodyV3 consumes and closes a response before making its bytes
// available. A complete read cannot mask a close error.
func readBodyV3(response *http.Response, maximum int) (result []byte, err error) {
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil {
			result = nil
			err = ErrRetrieval
		}
	}()
	if len(response.Header.Values("Content-Encoding")) != 0 || len(response.Header.Values("Content-Range")) != 0 {
		return nil, ErrRetrieval
	}
	if response.StatusCode == http.StatusServiceUnavailable {
		body, err := io.ReadAll(io.LimitReader(response.Body, 65))
		if err != nil {
			return nil, ErrRetrieval
		}
		if string(body) == ErrServerBehind.Error()+"\n" {
			return nil, ErrServerBehind
		}
		return nil, ErrRetrieval
	}
	if response.StatusCode != http.StatusOK || len(response.Header.Values("Content-Type")) != 1 || response.Header.Get("Content-Type") != "application/octet-stream" {
		return nil, ErrRetrieval
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maximum)+1))
	if err != nil {
		return nil, ErrRetrieval
	}
	if len(body) > maximum {
		return nil, ErrLimit
	}
	return body, nil
}
