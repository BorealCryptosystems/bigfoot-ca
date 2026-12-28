// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// Keep compact proofs comfortably below Go's default one MiB header limit.
// Larger proofs use the composite JSON body instead.
const maxCompositeHeaderProofBytes = composite.GoHTTPHeaderBytes / 2

// RenewWithCompositeProof posts the old holder's signed x5c proof once.
// maxBytes bounds the proof and both JSON messages in bytes. The caller must
// validate the returned chain, subject identity, key and new serial.
func (c *Client) RenewWithCompositeProof(ctx context.Context, proof string, maxBytes int64) (*api.SignResponse, error) {
	return c.postCompositeProof(ctx, "/renew", proof, map[string]any{}, maxBytes)
}

// RekeyWithCompositeProof requires a complete DER replacement CSR. The caller
// retains ownership of csrDER and must bind it to the proof. Request and
// response limits and verification duties match RenewWithCompositeProof.
func (c *Client) RekeyWithCompositeProof(ctx context.Context, proof string, csrDER []byte, maxBytes int64) (*api.SignResponse, error) {
	if len(csrDER) == 0 || int64(len(csrDER)) > maxBytes || len(csrDER) > composite.MaxTransportChainDERBytes {
		return nil, errors.New("invalid composite rekey request size")
	}
	csr, err := composite.ParseCertificateRequest(csrDER, composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
	if err != nil || csr.VerifySignature(csr.SubjectPublicKey()) != nil {
		return nil, errors.New("invalid composite rekey CSR")
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return c.postCompositeProof(ctx, "/rekey", proof, map[string]any{"csr": string(encoded)}, maxBytes)
}

func (c *Client) postCompositeProof(ctx context.Context, path, proof string, body map[string]any, maxBytes int64) (*api.SignResponse, error) {
	if c == nil || c.client == nil || c.client.Client == nil || c.endpoint == nil || ctx == nil ||
		maxBytes <= 0 || maxBytes == math.MaxInt64 || len(proof) == 0 || int64(len(proof)) > maxBytes ||
		strings.ContainsAny(proof, " \t\r\n") {
		return nil, errors.New("invalid composite proof client input")
	}
	if c.endpoint.Scheme != "https" || c.endpoint.Host == "" || c.endpoint.User != nil || c.endpoint.RawQuery != "" ||
		c.endpoint.Fragment != "" || c.endpoint.Path != "" && c.endpoint.Path != "/" {
		return nil, errors.New("composite CA URL must be an HTTPS origin")
	}
	encoded, bodyProof, err := compositeRequestBody(proof, body)
	if err != nil || int64(len(encoded)) > maxBytes {
		return nil, errors.New("composite CA request exceeds the configured input limit")
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: path})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Bigfoot-Proof", "composite-x5c")
	enforceRequestID(req)
	if !bodyProof {
		req.Header.Set("Authorization", "Bearer "+proof)
	}
	client, err := c.isolatedProofClient("composite")
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	response, err := client.Do(req)
	if err != nil {
		return nil, clientError(err)
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err := errors.Join(readErr, response.Body.Close()); err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("composite CA response exceeds the configured input limit")
	}
	if response.StatusCode >= http.StatusBadRequest {
		return nil, decodeCAError(response, data)
	}
	if response.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("composite CA returned HTTP %d", response.StatusCode)
	}
	var signed api.SignResponse
	if err := json.Unmarshal(data, &signed); err != nil || signed.ServerPEM.Certificate == nil ||
		signed.CaPEM.Certificate == nil || len(signed.CertChainPEM) < 2 {
		return nil, errors.New("invalid composite proof response")
	}
	signed.TLS = response.TLS
	return &signed, nil
}

// The proof authenticates the old holder. Never substitute a transport
// certificate, resume its session, follow a redirect or replay the request.
func (c *Client) isolatedProofClient(label string) (*http.Client, error) {
	httpClient := *c.client.Client
	transport, ok := httpClient.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify ||
		transport.DialTLS != nil || transport.DialTLSContext != nil {
		return nil, errors.New(label + " proof requires a TLS service transport")
	}
	isolated := transport.Clone()
	isolated.TLSClientConfig = transport.TLSClientConfig.Clone()
	isolated.TLSClientConfig.Certificates = nil
	isolated.TLSClientConfig.GetClientCertificate = nil
	httpClient.Transport = isolated
	isolated.TLSClientConfig.ClientSessionCache = nil
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New(label + " proof redirect is not allowed")
	}
	return &httpClient, nil
}

func compositeRequestBody(proof string, body map[string]any) ([]byte, bool, error) {
	bodyProof := len(proof) > maxCompositeHeaderProofBytes
	if bodyProof {
		copyBody := make(map[string]any, len(body)+1)
		for key, value := range body {
			copyBody[key] = value
		}
		copyBody["token"] = proof
		body = copyBody
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, false, err
	}
	return encoded, bodyProof, nil
}
