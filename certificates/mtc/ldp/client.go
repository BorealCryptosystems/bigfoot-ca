// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ldp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

var ErrRetrieval = errors.New("mtc ldp: retrieval failed")

// RetrievalPolicy is independently authenticated per CA. AllowedBaseURIs
// authorize exact certificate-provided URLs; AllowedCIDRs authorize the
// actual resolved destination addresses, including private ranges only when
// the operator explicitly includes them. TLSRootsDER is a separate HTTPS
// transport trust pool; MTC checkpoint keys remain in GenericTrust.
type RetrievalPolicy struct {
	ExperimentalOID         string
	AllowedBaseURIs         []string
	AllowedCIDRs            []string
	TLSRootsDER             [][]byte
	MaxURIBytes             int
	MaxResponseBytes        int
	MaxLandmarkBytes        int
	MaxActiveLandmarks      int
	MaxProofs               int
	MaxHashesPerProof       int
	MaxSignatures           int
	TimeoutSeconds          int
	MaxCheckpointAgeSeconds int
	MaxFutureSkewSeconds    int
}

// Validate checks the authenticated policy without opening a network or
// consulting the host trust store.
func (policy RetrievalPolicy) Validate() error {
	if _, err := ExperimentalOID(policy.ExperimentalOID); err != nil {
		return err
	}
	if len(policy.AllowedBaseURIs) == 0 || len(policy.AllowedBaseURIs) > 8 ||
		len(policy.AllowedCIDRs) == 0 || len(policy.AllowedCIDRs) > 32 ||
		policy.MaxURIBytes <= 0 || policy.MaxURIBytes > 4096 ||
		policy.MaxResponseBytes <= 0 || policy.MaxResponseBytes > maxVector24 ||
		policy.MaxLandmarkBytes <= 0 ||
		policy.MaxLandmarkBytes > policy.MaxResponseBytes ||
		policy.MaxActiveLandmarks <= 0 || policy.MaxActiveLandmarks > 256 ||
		policy.TimeoutSeconds <= 0 || policy.TimeoutSeconds > 3600 ||
		policy.MaxCheckpointAgeSeconds <= 0 ||
		policy.MaxCheckpointAgeSeconds > 86400 ||
		policy.MaxFutureSkewSeconds < 0 ||
		policy.MaxFutureSkewSeconds > 3600 ||
		!(Limits{
			MaxResponseBytes:   policy.MaxResponseBytes,
			MaxLandmarkBytes:   policy.MaxLandmarkBytes,
			MaxCheckpointBytes: policy.MaxResponseBytes,
			MaxProofs:          policy.MaxProofs,
			MaxHashesPerProof:  policy.MaxHashesPerProof,
			MaxSignatures:      policy.MaxSignatures,
		}).valid() {
		return ErrLimit
	}
	seen := make(map[string]struct{}, len(policy.AllowedBaseURIs))
	for _, value := range policy.AllowedBaseURIs {
		if _, err := ParseBaseURI(value, policy.MaxURIBytes); err != nil {
			return err
		}
		if _, duplicate := seen[value]; duplicate {
			return ErrEncoding
		}
		seen[value] = struct{}{}
	}
	for _, value := range policy.AllowedCIDRs {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.String() != value {
			return ErrEncoding
		}
	}
	if len(policy.TLSRootsDER) > 16 {
		return ErrLimit
	}
	for _, der := range policy.TLSRootsDER {
		if len(der) == 0 || len(der) > 64<<10 {
			return ErrLimit
		}
		root, err := x509.ParseCertificate(der)
		if err != nil || !root.IsCA {
			return ErrEncoding
		}
	}
	return nil
}

// Client owns one bounded HTTPS transport. It never uses environment proxy
// settings or follows redirects, and it checks the resolved IP before dialing.
type Client struct {
	policy       RetrievalPolicy
	allowedURIs  map[string]struct{}
	prefixes     []netip.Prefix
	destinations map[string]struct{}
	http         *http.Client
}

// NewClient validates an operator-approved policy before any network call.
func NewClient(policy RetrievalPolicy) (*Client, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	client := &Client{
		policy: policy,
		allowedURIs: make(map[string]struct{},
			len(policy.AllowedBaseURIs)),
		destinations: make(map[string]struct{},
			len(policy.AllowedBaseURIs)),
	}
	for _, value := range policy.AllowedBaseURIs {
		uri, err := ParseBaseURI(value, policy.MaxURIBytes)
		if err != nil {
			return nil, err
		}
		if _, exists := client.allowedURIs[value]; exists {
			return nil, ErrEncoding
		}
		client.allowedURIs[value] = struct{}{}
		port := uri.Port()
		if port == "" {
			port = "443"
		}
		client.destinations[net.JoinHostPort(uri.Hostname(), port)] =
			struct{}{}
	}
	for _, value := range policy.AllowedCIDRs {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.String() != value {
			return nil, ErrEncoding
		}
		client.prefixes = append(client.prefixes, prefix)
	}
	roots, err := retrievalRoots(policy.TLSRootsDER)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
		},
		DialContext:            client.dialContext,
		DisableCompression:     true,
		MaxConnsPerHost:        4,
		MaxIdleConnsPerHost:    2,
		MaxResponseHeaderBytes: 8 << 10,
		IdleConnTimeout:        30 * time.Second,
	}
	client.http = &http.Client{
		Transport: transport,
		Timeout:   time.Duration(policy.TimeoutSeconds) * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRetrieval
		},
	}
	return client, nil
}

func retrievalRoots(der [][]byte) (*x509.CertPool, error) {
	if len(der) == 0 {
		return x509.SystemCertPool()
	}
	if len(der) > 16 {
		return nil, ErrLimit
	}
	roots := x509.NewCertPool()
	for _, encoded := range der {
		if len(encoded) == 0 || len(encoded) > 64<<10 {
			return nil, ErrLimit
		}
		cert, err := x509.ParseCertificate(encoded)
		if err != nil || !cert.IsCA {
			return nil, ErrEncoding
		}
		roots.AddCert(cert)
	}
	return roots, nil
}

func (client *Client) dialContext(ctx context.Context, network,
	address string,
) (net.Conn, error) {
	if client == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrRetrieval
	}
	if _, allowed := client.destinations[address]; !allowed {
		return nil, ErrRetrieval
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, ErrRetrieval
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 || len(addresses) > 16 {
		return nil, ErrRetrieval
	}
	dialer := &net.Dialer{}
	for _, candidate := range addresses {
		ip, err := netip.ParseAddr(candidate.IP.String())
		if err != nil || !client.allowedIP(ip.Unmap()) {
			continue
		}
		connection, err := dialer.DialContext(ctx, network,
			net.JoinHostPort(ip.String(), port))
		if err == nil {
			return connection, nil
		}
	}
	return nil, ErrRetrieval
}

func (client *Client) allowedIP(ip netip.Addr) bool {
	for _, prefix := range client.prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (client *Client) fetch(ctx context.Context, baseURI string,
	source certificate.GenericSource,
) (Response, error) {
	uri, err := RequestURL(baseURI, client.policy.MaxURIBytes,
		source.Interval)
	if err != nil {
		return Response{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		uri.String(), nil)
	if err != nil {
		return Response{}, ErrRetrieval
	}
	request.Header.Set("Accept", "application/octet-stream")
	response, err := client.http.Do(request)
	if err != nil {
		return Response{}, ErrRetrieval
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK ||
		response.Header.Get("Content-Type") != "application/octet-stream" ||
		response.Header.Get("Content-Encoding") != "" {
		return Response{}, ErrRetrieval
	}
	body, err := io.ReadAll(io.LimitReader(response.Body,
		int64(client.policy.MaxResponseBytes)+1))
	if err != nil || len(body) > client.policy.MaxResponseBytes {
		return Response{}, ErrRetrieval
	}
	return ParseResponse(body, Limits{
		MaxResponseBytes:   client.policy.MaxResponseBytes,
		MaxLandmarkBytes:   client.policy.MaxLandmarkBytes,
		MaxCheckpointBytes: client.policy.MaxResponseBytes,
		MaxProofs:          client.policy.MaxProofs,
		MaxHashesPerProof:  client.policy.MaxHashesPerProof,
		MaxSignatures:      client.policy.MaxSignatures,
	})
}

// Retrieve uses only certificate URIs that exactly match an authenticated
// authority policy. Each response is verified locally; failure of one allowed
// endpoint may be followed by another, but no failure grants trust.
func (client *Client) Retrieve(ctx context.Context,
	source certificate.GenericSource, policy certificate.GenericTrust,
) (Landmark, error) {
	now := time.Now().UTC()
	policy.Certificate.Now = now
	if client == nil || ctx == nil || ctx.Err() != nil ||
		source.Leaf == nil || len(source.Leaf.Raw) == 0 ||
		policy.Validate() != nil || source.LogNumber !=
		policy.Certificate.LogNumber {
		return Landmark{}, ErrRetrieval
	}
	checked, err := certificate.ParseGenericSource(source.Leaf.Raw, policy)
	if err != nil || checked.LogNumber != source.LogNumber ||
		checked.Index != source.Index || checked.Interval != source.Interval ||
		checked.Root != source.Root {
		return Landmark{}, ErrRetrieval
	}
	source = checked
	ctx, cancel := context.WithTimeout(ctx,
		time.Duration(client.policy.TimeoutSeconds)*time.Second)
	defer cancel()
	// The encoded byte limit bounds the presented URI count. The smaller
	// allowlist governs network access, not the certificate's list length.
	value, err := ParseExtension(source.Leaf,
		client.policy.ExperimentalOID,
		client.policy.MaxURIBytes, client.policy.MaxURIBytes)
	if err != nil {
		return Landmark{}, ErrRetrieval
	}
	for _, baseURI := range value {
		if _, allowed := client.allowedURIs[baseURI]; !allowed {
			continue
		}
		response, err := client.fetch(ctx, baseURI, source)
		if err != nil {
			continue
		}
		now := time.Now().UTC()
		landmark, err := AuthenticateResponse(response,
			source, policy, now, Freshness{
				MaxAge: time.Duration(client.policy.MaxCheckpointAgeSeconds) *
					time.Second,
				MaxFutureSkew: time.Duration(client.policy.MaxFutureSkewSeconds) *
					time.Second,
			}, client.policy.MaxLandmarkBytes,
			client.policy.MaxActiveLandmarks)
		if err == nil {
			return landmark, nil
		}
	}
	return Landmark{}, ErrRetrieval
}

// Close releases idle HTTPS connections owned by the client.
func (client *Client) Close() {
	if client != nil && client.http != nil {
		client.http.CloseIdleConnections()
	}
}
