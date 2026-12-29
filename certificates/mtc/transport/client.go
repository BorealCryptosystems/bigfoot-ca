// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"time"
)

var ErrRemote = errors.New("mtc rpc: remote service unavailable")

type ClientOptions struct {
	Timeout          time.Duration
	MaxRequestBytes  int64
	MaxResponseBytes int64
}

type Client struct {
	base    string
	http    *http.Client
	options ClientOptions
	public  bool
}

// CloseIdleConnections releases idle TLS connections owned by this client.
// It does not interrupt active requests; callers cancel their contexts first.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

// NewClient pins one HTTPS destination and never follows redirects or uses a
// proxy. The configured TLS identity and trust roots are supplied by the CA.
func NewClient(baseURL string, tlsConfig *tls.Config, options ClientOptions) (*Client, error) {
	return newClient(baseURL, tlsConfig, options, true)
}

// NewPublicClient pins a C2SP HTTPS prefix without a client certificate.
// Trust roots are supplied independently by the relying party. It does not
// use a proxy or follow redirects; the prefix cannot change on the wire.
func NewPublicClient(prefixURL string, tlsConfig *tls.Config,
	options ClientOptions,
) (*Client, error) {
	return newClient(prefixURL, tlsConfig, options, false)
}

func newClient(baseURL string, tlsConfig *tls.Config, options ClientOptions,
	private bool,
) (*Client, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.RawPath != "" || parsed.Opaque != "" ||
		parsed.String() != baseURL || tlsConfig == nil ||
		tlsConfig.InsecureSkipVerify || tlsConfig.RootCAs == nil ||
		options.Timeout <= 0 || options.MaxRequestBytes <= 0 ||
		options.MaxResponseBytes <= 0 || options.MaxResponseBytes == math.MaxInt64 {
		return nil, errInput
	}
	if private {
		if parsed.Path != "" && parsed.Path != "/" ||
			len(tlsConfig.Certificates) == 0 && tlsConfig.GetClientCertificate == nil {
			return nil, errInput
		}
	} else if !canonicalPublicURL(baseURL, true) ||
		len(tlsConfig.Certificates) != 0 ||
		tlsConfig.GetClientCertificate != nil {
		return nil, errInput
	}
	clone := tlsConfig.Clone()
	if clone.MinVersion < tls.VersionTLS13 {
		clone.MinVersion = tls.VersionTLS13
	}
	pinnedBase := parsed.Scheme + "://" + parsed.Host
	if !private {
		pinnedBase += parsed.Path
	}
	return &Client{
		base:   pinnedBase,
		public: !private,
		http: &http.Client{
			Timeout: options.Timeout,
			Transport: &http.Transport{
				TLSClientConfig: clone,
				Proxy:           nil,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		options: options,
	}, nil
}

func (c *Client) call(ctx context.Context, method, path string, request, response any) (int, error) {
	if c == nil || c.http == nil {
		return 0, errInput
	}
	var body io.Reader
	if request != nil {
		data, err := json.Marshal(request)
		if err != nil || int64(len(data)) > c.options.MaxRequestBytes {
			return 0, errInput
		}
		body = bytes.NewReader(data)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return 0, err
	}
	if request != nil {
		httpRequest.Header.Set("Content-Type", "application/json")
	}
	httpResponse, err := c.http.Do(httpRequest)
	if err != nil {
		return 0, err
	}
	defer httpResponse.Body.Close()
	if httpResponse.StatusCode != http.StatusOK {
		return httpResponse.StatusCode, ErrRemote
	}
	data, err := io.ReadAll(io.LimitReader(httpResponse.Body, c.options.MaxResponseBytes+1))
	if err != nil || int64(len(data)) > c.options.MaxResponseBytes {
		return httpResponse.StatusCode, ErrRemote
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(response); err != nil {
		return httpResponse.StatusCode, ErrRemote
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return httpResponse.StatusCode, ErrRemote
	}
	return httpResponse.StatusCode, nil
}
