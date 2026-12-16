// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

const mtcPropertiesMediaType = "application/pem-certificate-chain-with-properties"

func rejectMTCACMERedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// MTCBundle is a bounded ACME download. PEM and the properties are untrusted
// until a separate MTC trust policy validates the leaf and its proof.
type MTCBundle struct {
	PEM          []byte
	AnchorID     []byte
	Groups       [][]byte
	AlternateURL string
	RetryAfter   time.Duration
	Pending      bool
}

// FetchMTCOrder reads an order through signed POST-as-GET without following
// redirects. The endpoint must be HTTPS on the directory origin; maxBytes
// bounds the JSON response before decoding. It does not create an account or
// change the order state.
func (c *ACMEClient) FetchMTCOrder(endpoint string, maxBytes int64) (*acme.Order, error) {
	if c == nil || c.dir == nil || maxBytes <= 0 || maxBytes >= math.MaxInt64 ||
		!sameACMEOrigin(endpoint, c.dir.NewAccount) {
		return nil, errors.New("invalid MTC ACME order endpoint or size limit")
	}
	response, err := c.postWithAccept(nil, endpoint, "application/json", withKid(c))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	return parseMTCOrderResponse(response, maxBytes)
}

// FinalizeMTCOrder submits the signed CSR to a same-origin ACME URL without
// following redirects. It does not wait for the deferred certificate.
func (c *ACMEClient) FinalizeMTCOrder(endpoint string,
	csr *x509.CertificateRequest,
) error {
	if c == nil || c.dir == nil || csr == nil || len(csr.Raw) == 0 ||
		!sameACMEOrigin(endpoint, c.dir.NewAccount) {
		return errors.New("invalid MTC ACME finalize endpoint or CSR")
	}
	payload, err := json.Marshal(acmeAPI.FinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csr.Raw),
	})
	if err != nil {
		return fmt.Errorf("encode MTC finalize request: %w", err)
	}
	response, err := c.postWithAccept(payload, endpoint, "application/json", withKid(c))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("MTC ACME finalize returned HTTP %d", response.StatusCode)
	}
	return nil
}

// RevokeMTCCertificate submits the exact DER supplied by the caller through
// its existing ACME account. The caller validates the certificate before use;
// the server owns revocation authorization. This method confines the JWS to
// the directory origin and refuses redirects.
func (c *ACMEClient) RevokeMTCCertificate(der []byte, reason *int) error {
	if c == nil || c.dir == nil || len(der) == 0 ||
		!sameACMEOrigin(c.dir.RevokeCert, c.dir.NewAccount) {
		return errors.New("invalid MTC ACME revocation endpoint or certificate")
	}
	payload, err := json.Marshal(struct {
		Certificate string `json:"certificate"`
		Reason      *int   `json:"reason,omitempty"`
	}{Certificate: base64.RawURLEncoding.EncodeToString(der), Reason: reason})
	if err != nil {
		return fmt.Errorf("encode MTC revocation request: %w", err)
	}
	response, err := c.postWithAccept(payload, c.dir.RevokeCert,
		"application/json", withKid(c))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("MTC ACME revocation returned HTTP %d", response.StatusCode)
	}
	return nil
}

func parseMTCOrderResponse(response *http.Response, maxBytes int64) (*acme.Order, error) {
	if response == nil || response.Body == nil || maxBytes <= 0 ||
		maxBytes >= math.MaxInt64 {
		return nil, errors.New("invalid MTC ACME order response")
	}
	if response.StatusCode != http.StatusOK ||
		response.Header.Get("Content-Type") != "application/json" ||
		response.Header.Get("Content-Encoding") != "" ||
		response.ContentLength > maxBytes {
		return nil, fmt.Errorf("unexpected MTC ACME order response: HTTP %d",
			response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil || int64(len(body)) > maxBytes {
		return nil, errors.New("MTC ACME order response exceeds limit")
	}
	var order acme.Order
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&order); err != nil ||
		decoder.Decode(new(any)) != io.EOF || order.Status == "" {
		return nil, errors.New("invalid MTC ACME order response")
	}
	return &order, nil
}

// FetchMTCBundle makes an authenticated ACME POST-as-GET for a standalone or
// landmark-relative certificate. maxBytes is a required bound on the encoded
// response; callers derive it from their selected MTC trust policy. A pending
// alternative has Pending set and a positive RetryAfter, with no certificate.
func (c *ACMEClient) FetchMTCBundle(endpoint string, maxBytes int64) (MTCBundle, error) {
	if c == nil || c.dir == nil || maxBytes <= 0 || maxBytes >= math.MaxInt64 ||
		!sameACMEOrigin(endpoint, c.dir.NewAccount) {
		return MTCBundle{}, errors.New("invalid MTC ACME endpoint or size limit")
	}
	response, err := c.postWithAccept(nil, endpoint, mtcPropertiesMediaType, withKid(c))
	if err != nil {
		return MTCBundle{}, err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return MTCBundle{}, fmt.Errorf("MTC ACME request failed with HTTP %d",
			response.StatusCode)
	}
	return parseMTCBundleResponse(response, maxBytes, c.dir.NewAccount)
}

func sameACMEOrigin(candidate, directoryEndpoint string) bool {
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Path == "" {
		return false
	}
	directory, err := url.Parse(directoryEndpoint)
	return err == nil && directory.Scheme == "https" &&
		strings.EqualFold(parsed.Host, directory.Host)
}

func parseMTCBundleResponse(response *http.Response, maxBytes int64,
	directoryEndpoint string,
) (MTCBundle, error) {
	if response == nil || response.Body == nil || maxBytes <= 0 ||
		maxBytes >= math.MaxInt64 {
		return MTCBundle{}, errors.New("invalid MTC ACME response")
	}
	if response.StatusCode == http.StatusAccepted {
		seconds, err := strconv.ParseInt(response.Header.Get("Retry-After"), 10, 64)
		if err != nil || seconds <= 0 || seconds > math.MaxInt64/int64(time.Second) ||
			response.ContentLength > 0 {
			return MTCBundle{}, errors.New("invalid pending MTC certificate response")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 1))
		if err != nil || len(body) != 0 {
			return MTCBundle{}, errors.New("pending MTC response contains a body")
		}
		return MTCBundle{Pending: true, RetryAfter: time.Duration(seconds) * time.Second}, nil
	}
	if response.StatusCode != http.StatusOK ||
		response.Header.Get("Content-Type") != mtcPropertiesMediaType ||
		response.Header.Get("Content-Encoding") != "" ||
		response.ContentLength > maxBytes {
		return MTCBundle{}, errors.New("unexpected MTC certificate response")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil || int64(len(body)) > maxBytes {
		return MTCBundle{}, errors.New("MTC certificate response exceeds limit")
	}
	anchorID, groups, err := parseMTCPropertiesBundle(body)
	if err != nil {
		return MTCBundle{}, err
	}
	alternateURL, err := mtcAlternateURL(response.Header.Values("Link"),
		directoryEndpoint)
	if err != nil {
		return MTCBundle{}, err
	}
	return MTCBundle{PEM: body, AnchorID: anchorID, Groups: groups,
		AlternateURL: alternateURL}, nil
}

func parseMTCPropertiesBundle(body []byte) ([]byte, [][]byte, error) {
	if !bytes.HasPrefix(body, []byte("-----BEGIN CERTIFICATE PROPERTIES-----")) {
		return nil, nil, errors.New("MTC certificate properties are missing")
	}
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE PROPERTIES" ||
		len(block.Headers) != 0 {
		return nil, nil, errors.New("invalid MTC certificate properties")
	}
	anchorID, groups, err := transport.DecodeCertificateProperties(block.Bytes)
	if err != nil {
		return nil, nil, errors.New("invalid MTC certificate properties")
	}
	certificates := 0
	for len(rest) != 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, nil, errors.New("unexpected data in MTC certificate bundle")
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" ||
			len(block.Headers) != 0 || len(block.Bytes) == 0 {
			return nil, nil, errors.New("invalid MTC certificate PEM block")
		}
		certificates++
		rest = next
	}
	if certificates == 0 {
		return nil, nil, errors.New("MTC certificate is missing")
	}
	return anchorID, groups, nil
}

func mtcAlternateURL(values []string, directoryEndpoint string) (string, error) {
	var alternative string
	for _, value := range values {
		for _, field := range strings.Split(value, ",") {
			field = strings.TrimSpace(field)
			if !strings.HasSuffix(field, `;rel="acme-optional-alternate"`) {
				continue
			}
			field = strings.TrimSuffix(field, `;rel="acme-optional-alternate"`)
			if len(field) < 3 || field[0] != '<' || field[len(field)-1] != '>' ||
				alternative != "" {
				return "", errors.New("invalid MTC alternative link")
			}
			alternative = field[1 : len(field)-1]
			if !sameACMEOrigin(alternative, directoryEndpoint) {
				return "", fmt.Errorf("MTC alternative is outside ACME origin")
			}
		}
	}
	return alternative, nil
}
