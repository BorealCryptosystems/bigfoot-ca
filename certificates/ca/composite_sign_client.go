package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
)

// SignCompositeWithLimit signs a composite CSR while bounding the HTTP
// response before the certificate chain is decoded. maxBytes is the maximum
// number of JSON response bytes, including all chain copies. The caller owns
// req and may cancel the operation through ctx. An oversized, malformed or
// unsuccessful response returns an error; the regular client's TLS transport
// and retry policy are retained.
func (c *Client) SignCompositeWithLimit(ctx context.Context, req *api.SignRequest, maxBytes int64) (*api.SignResponse, error) {
	return c.signWithLimit(ctx, req, maxBytes, "composite")
}

// SignSLHWithLimit sends a signed SLH CSR over the normal TLS transport and
// bounds the JSON response before decoding. It does not infer trust from the
// response; callers must verify the returned DER against a CA root.
func (c *Client) SignSLHWithLimit(ctx context.Context, req *api.SignRequest, maxBytes int64) (*api.SignResponse, error) {
	return c.signWithLimit(ctx, req, maxBytes, "SLH")
}

func (c *Client) signWithLimit(ctx context.Context, req *api.SignRequest, maxBytes int64, label string) (*api.SignResponse, error) {
	if maxBytes <= 0 || maxBytes == int64(^uint64(0)>>1) {
		return nil, fmt.Errorf("%s response limit must be positive", label)
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal %s sign request: %w", label, err)
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: "/sign"})
	var retried bool
	for {
		resp, err := c.client.PostWithContext(ctx, u.String(), "application/json", bytes.NewReader(body))
		if err != nil {
			return nil, clientError(err)
		}
		if resp.StatusCode >= http.StatusBadRequest &&
			!retried && c.retryOnError(resp) {
			retried = true
			continue
		}
		if resp.ContentLength > maxBytes {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("%s CA response exceeds the configured input limit", label)
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		closeErr := resp.Body.Close()
		if readErr != nil || closeErr != nil {
			return nil, errors.Join(readErr, closeErr)
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("%s CA response exceeds the configured input limit", label)
		}
		if resp.StatusCode >= http.StatusBadRequest {
			resp.Body = io.NopCloser(bytes.NewReader(data))
			return nil, readError(resp)
		}
		var sign api.SignResponse
		if err := json.Unmarshal(data, &sign); err != nil {
			return nil, fmt.Errorf("decode %s CA response: %w", label, err)
		}
		sign.TLS = resp.TLS
		return &sign, nil
	}
}
