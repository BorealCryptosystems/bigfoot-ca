// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

const mtcPropertiesMediaType = transport.CertificatePropertiesMediaType
const mtcPEMMediaType = "application/pem-certificate-chain"

func rejectMTCACMERedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// MTCBundle is a bounded ACME download. PEM and the properties are untrusted
// until a separate MTC trust policy validates the leaf and its proof.
type MTCBundle struct {
	PEM            []byte
	AnchorID       []byte
	Groups         [][]byte
	AlternateURLs  []string
	AlternateError error
	RetryAfter     time.Duration
	Pending        bool
}

// MTCReadHTTPError classifies an authenticated MTC POST-as-GET response.
// Temporary describes HTTP 408, 429 and 5xx; the caller owns retry policy.
// Error never includes the remote detail or a resource URL.
type MTCReadHTTPError struct {
	StatusCode int
	Temporary  bool
	RetryAfter time.Duration
	cause      error
}

func (e *MTCReadHTTPError) Error() string {
	if e == nil {
		return "MTC ACME read response is unavailable"
	}
	return fmt.Sprintf("MTC ACME read returned HTTP %d", e.StatusCode)
}

func (e *MTCReadHTTPError) Unwrap() error {
	return e.cause
}

func (c *ACMEClient) mtcReadHTTPError(response *http.Response) error {
	if response == nil {
		return errors.New("MTC ACME read response is unavailable")
	}
	status := response.StatusCode
	result := &MTCReadHTTPError{
		StatusCode: status,
		Temporary: status == http.StatusRequestTimeout ||
			status == http.StatusTooManyRequests ||
			status >= http.StatusInternalServerError,
	}
	if result.Temporary {
		result.RetryAfter = mtcRetryAfter(response.Header.Get("Retry-After"), time.Now())
	}
	if response.Body != nil {
		result.cause = c.readGenericACMEProblem(response)
	}
	return result
}

// FetchMTCOrder reads an order through signed POST-as-GET without following
// redirects. The endpoint must be HTTPS on an approved origin; maxBytes
// bounds the JSON response before decoding. It does not create an account or
// change the order state.
func (c *ACMEClient) FetchMTCOrder(endpoint string, maxBytes int64) (*acme.Order, error) {
	return c.FetchMTCOrderContext(context.Background(), endpoint, maxBytes)
}

// FetchMTCOrderContext reads an MTC order with caller-controlled cancellation.
// A transport failure after the signed POST may leave the read result unknown;
// it never makes the order itself invalid or authorizes an automatic retry.
func (c *ACMEClient) FetchMTCOrderContext(ctx context.Context,
	endpoint string, maxBytes int64,
) (*acme.Order, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil || c.dir == nil || maxBytes <= 0 || maxBytes >= math.MaxInt64 ||
		!c.validMTCResourceURL(endpoint) {
		return nil, errors.New("invalid MTC ACME order endpoint or size limit")
	}
	response, err := c.postWithAcceptContext(ctx, nil, endpoint,
		"application/json", withKid(c))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return nil, c.mtcReadHTTPError(response)
	}
	order, err := parseMTCOrderResponse(response, maxBytes)
	if err != nil {
		return nil, err
	}
	if c.strictResources {
		if !validACMEOrderSnapshot(order) {
			return nil, errors.New("invalid MTC ACME order response")
		}
	}
	order.ID = endpoint
	return order, nil
}

// FinalizeMTCOrder submits the signed CSR to an approved ACME URL without
// following redirects. It does not wait for the deferred certificate.
func (c *ACMEClient) FinalizeMTCOrder(endpoint string,
	csr *x509.CertificateRequest,
) error {
	return c.FinalizeMTCOrderContext(context.Background(), endpoint, csr)
}

// FinalizeMTCOrderContext binds nonce retrieval and the single finalize POST
// to ctx. An uncertain result must be reconciled by reading the original order.
func (c *ACMEClient) FinalizeMTCOrderContext(ctx context.Context, endpoint string, csr *x509.CertificateRequest) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if c == nil || c.dir == nil || csr == nil || len(csr.Raw) == 0 ||
		!c.validMTCResourceURL(endpoint) {
		return errors.New("invalid MTC ACME finalize endpoint or CSR")
	}
	payload, err := json.Marshal(acmeAPI.FinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csr.Raw),
	})
	if err != nil {
		return fmt.Errorf("encode MTC finalize request: %w", err)
	}
	response, err := c.postMutationContext(ctx, payload, endpoint, "application/json", withKid(c))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	return c.mtcFinalizeResult(response)
}

func (c *ACMEClient) mtcFinalizeResult(response *http.Response) error {
	if response.StatusCode >= http.StatusBadRequest {
		return c.mtcMutationProblem(response, false)
	}
	// Finalization must return an order, including for a Bigfoot account.
	// A truncated response does not establish a refusal.
	return validateMTCFinalizeResponse(response)
}

func validateMTCFinalizeResponse(response *http.Response) error {
	if response == nil || response.Body == nil || response.StatusCode != http.StatusOK {
		return &ACMEMutationOutcomeUncertainError{}
	}
	var order acme.Order
	if err := readStrictACMEJSON(response, &order); err != nil || !validACMEOrderSnapshot(&order) {
		return &ACMEMutationOutcomeUncertainError{cause: err}
	}
	return nil
}

// RevokeMTCCertificate submits the exact DER supplied by the caller through
// its existing ACME account. The caller validates the certificate before use;
// the server owns revocation authorization. This method confines the JWS to
// an approved origin and refuses redirects.
func (c *ACMEClient) RevokeMTCCertificate(der []byte, reason *int) error {
	return c.RevokeMTCCertificateContext(context.Background(), der, reason)
}

// RevokeMTCCertificateContext sends exactly the supplied representation.
// A successful response confirms revocation, not publication of a new CRL.
// An interrupted POST does not authorize the caller to repeat it.
func (c *ACMEClient) RevokeMTCCertificateContext(ctx context.Context, der []byte, reason *int) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if c == nil || c.dir == nil || len(der) == 0 ||
		!c.validMTCResourceURL(c.dir.RevokeCert) {
		return errors.New("invalid MTC ACME revocation endpoint or certificate")
	}
	payload, err := json.Marshal(struct {
		Certificate string `json:"certificate"`
		Reason      *int   `json:"reason,omitempty"`
	}{Certificate: base64.RawURLEncoding.EncodeToString(der), Reason: reason})
	if err != nil {
		return fmt.Errorf("encode MTC revocation request: %w", err)
	}
	response, err := c.postMutationContext(ctx, payload, c.dir.RevokeCert,
		"application/json", withKid(c))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return c.mtcMutationProblem(response, true)
	}
	if response.StatusCode != http.StatusOK {
		return &ACMEMutationOutcomeUncertainError{}
	}
	return nil
}

// Bigfoot's authenticated publication failure is a durable result even though
// it uses HTTP 500. Other server failures do not establish a terminal state.
func (c *ACMEClient) mtcMutationProblem(response *http.Response, revoke bool) error {
	if c.strictResources {
		return c.readACMEMutationProblemResponse(response)
	}
	err := c.readNativeMutationProblem(response)
	var problem *acme.Error
	if revoke && response.StatusCode == http.StatusInternalServerError &&
		errors.As(err, &problem) && problem.Type == "urn:ietf:params:acme:error:serverInternal" &&
		problem.Detail == authority.ErrMTCRevocationPersisted.Error() {
		return errors.Join(authority.ErrMTCRevocationPersisted, problem)
	}
	return err
}

func parseMTCOrderResponse(response *http.Response, maxBytes int64) (*acme.Order, error) {
	if response == nil || response.Body == nil || maxBytes <= 0 ||
		maxBytes >= math.MaxInt64 {
		return nil, errors.New("invalid MTC ACME order response")
	}
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || mediaErr != nil ||
		len(response.Header.Values("Content-Type")) != 1 ||
		mediaType != "application/json" ||
		response.Header.Get("Content-Encoding") != "" ||
		response.ContentLength > maxBytes {
		return nil, fmt.Errorf("unexpected MTC ACME order response: HTTP %d",
			response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return nil, &ACMEMutationOutcomeUncertainError{cause: err}
	}
	if int64(len(body)) > maxBytes {
		return nil, errors.New("MTC ACME order response exceeds limit")
	}
	if !utf8.Valid(body) ||
		rejectDuplicateACMEJSONFields(body, acmeOrderObject) != nil {
		return nil, errors.New("invalid MTC ACME order response")
	}
	var order acme.Order
	if err := json.Unmarshal(body, &order); err != nil || order.Status == "" {
		return nil, errors.New("invalid MTC ACME order response")
	}
	return &order, nil
}

// FetchMTCBundle makes an authenticated ACME POST-as-GET for a standalone or
// landmark-relative certificate. maxBytes is a required bound on the encoded
// response; callers derive it from their selected MTC trust policy. A pending
// alternative has Pending set and no certificate. RetryAfter is zero when the
// server omits the header or supplies an invalid value; the caller then uses
// its configured polling interval.
func (c *ACMEClient) FetchMTCBundle(endpoint string, maxBytes int64) (MTCBundle, error) {
	return c.FetchMTCBundleContext(context.Background(), endpoint, maxBytes)
}

// FetchMTCBundleContext reads a standalone or relative representation with
// caller-controlled cancellation. An interruption after POST is not a proof
// that the representation is unavailable.
func (c *ACMEClient) FetchMTCBundleContext(ctx context.Context,
	endpoint string, maxBytes int64,
) (MTCBundle, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return MTCBundle{}, err
	}
	if c == nil || c.dir == nil || maxBytes <= 0 || maxBytes >= math.MaxInt64 ||
		!c.validMTCResourceURL(endpoint) {
		return MTCBundle{}, errors.New("invalid MTC ACME endpoint or size limit")
	}
	response, err := c.postWithAcceptContext(ctx, nil, endpoint,
		mtcPropertiesMediaType+", "+mtcPEMMediaType, withKid(c))
	if err != nil {
		return MTCBundle{}, err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return MTCBundle{}, c.mtcReadHTTPError(response)
	}
	return parseMTCBundleResponseWithPolicy(response, maxBytes, endpoint,
		c.validMTCResourceURL)
}

func sameACMEOrigin(candidate, directoryEndpoint string) bool {
	return validACMEResourceSyntax(candidate) &&
		validateACMEResourceURL(directoryEndpoint, candidate) == nil
}

func (c *ACMEClient) validMTCResourceURL(candidate string) bool {
	return c != nil && validACMEResourceSyntax(candidate) &&
		c.validateResourceURL(candidate) == nil
}

func parseMTCBundleResponse(response *http.Response, maxBytes int64,
	certificateEndpoint string,
) (MTCBundle, error) {
	return parseMTCBundleResponseWithPolicy(response, maxBytes,
		certificateEndpoint, func(candidate string) bool {
			return sameACMEOrigin(candidate, certificateEndpoint)
		})
}

func parseMTCBundleResponseWithPolicy(response *http.Response, maxBytes int64,
	certificateEndpoint string, allowed func(string) bool,
) (MTCBundle, error) {
	if response == nil || response.Body == nil || maxBytes <= 0 ||
		maxBytes >= math.MaxInt64 || allowed == nil {
		return MTCBundle{}, errors.New("invalid MTC ACME response")
	}
	if response.StatusCode == http.StatusAccepted {
		if response.ContentLength > 0 {
			return MTCBundle{}, errors.New("invalid pending MTC certificate response")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 1))
		if err != nil {
			return MTCBundle{}, &ACMEMutationOutcomeUncertainError{cause: err}
		}
		if len(body) != 0 {
			return MTCBundle{}, errors.New("pending MTC response contains a body")
		}
		return MTCBundle{Pending: true,
			RetryAfter: mtcRetryAfter(response.Header.Get("Retry-After"), time.Now())}, nil
	}
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || mediaErr != nil ||
		len(response.Header.Values("Content-Type")) != 1 ||
		(mediaType != mtcPropertiesMediaType && mediaType != mtcPEMMediaType) ||
		response.Header.Get("Content-Encoding") != "" ||
		response.ContentLength > maxBytes {
		return MTCBundle{}, errors.New("unexpected MTC certificate response")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return MTCBundle{}, &ACMEMutationOutcomeUncertainError{cause: err}
	}
	if int64(len(body)) > maxBytes {
		return MTCBundle{}, errors.New("MTC certificate response exceeds limit")
	}
	anchorID, groups, err := parseMTCChainBundle(body, mediaType == mtcPropertiesMediaType)
	if err != nil {
		return MTCBundle{}, err
	}
	alternateURLs, err := mtcAlternateURLsWithPolicy(response.Header.Values("Link"),
		certificateEndpoint, allowed)
	// Optional links cannot invalidate an independently valid standalone
	// representation. On a malformed Link, no alternate URL is returned.
	return MTCBundle{PEM: body, AnchorID: anchorID, Groups: groups,
		AlternateURLs: alternateURLs, AlternateError: err}, nil
}

func parseMTCChainBundle(body []byte, requireProperties bool) ([]byte, [][]byte, error) {
	var anchorID []byte
	var groups [][]byte
	rest := body
	if bytes.HasPrefix(body, []byte("-----BEGIN CERTIFICATE PROPERTIES-----")) {
		block, next := pem.Decode(body)
		if block == nil || block.Type != "CERTIFICATE PROPERTIES" ||
			len(block.Headers) != 0 {
			return nil, nil, errors.New("invalid MTC certificate properties")
		}
		var err error
		anchorID, groups, err = transport.DecodeCertificateProperties(block.Bytes)
		if err != nil {
			return nil, nil, errors.New("invalid MTC certificate properties")
		}
		rest = next
	} else if requireProperties {
		return nil, nil, errors.New("MTC certificate properties are missing")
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

func mtcAlternateURLs(values []string, certificateEndpoint string) ([]string, error) {
	return mtcAlternateURLsWithPolicy(values, certificateEndpoint,
		func(candidate string) bool {
			return sameACMEOrigin(candidate, certificateEndpoint)
		})
}

func mtcAlternateURLsWithPolicy(values []string, certificateEndpoint string,
	allowed func(string) bool,
) ([]string, error) {
	base, err := url.Parse(certificateEndpoint)
	if err != nil || allowed == nil ||
		!sameACMEOrigin(certificateEndpoint, certificateEndpoint) ||
		!allowed(certificateEndpoint) {
		return nil, errors.New("invalid MTC certificate URL")
	}
	var alternatives []string
	var totalBytes, count int
	for _, value := range values {
		totalBytes += len(value)
		if totalBytes > maxGenericACMELinkBytes {
			return nil, errors.New("MTC Link header is too large")
		}
		links, err := splitACMELinkHeader(value)
		if err != nil {
			return nil, err
		}
		for _, link := range links {
			count++
			if count > maxGenericACMELinks {
				return nil, errors.New("too many MTC links")
			}
			target, relations, err := parseACMELink(link)
			if err != nil {
				return nil, err
			}
			isAlternate, err := hasMTCAlternateRelation(relations)
			if err != nil {
				return nil, err
			}
			if !isAlternate {
				continue
			}
			applies, err := mtcLinkAppliesToCertificate(link, base,
				certificateEndpoint)
			if err != nil {
				return nil, err
			}
			if !applies {
				continue
			}
			if len(target) > maxGenericACMEURLBytes || hasACMEControlByte(target) ||
				strings.ContainsAny(target, " \\<>\"#") {
				return nil, errors.New("invalid MTC alternative URL")
			}
			reference, err := url.Parse(target)
			if err != nil {
				return nil, errors.New("invalid MTC alternative URL")
			}
			alternative := target
			if !reference.IsAbs() {
				alternative = base.ResolveReference(reference).String()
			}
			if !validACMEResourceSyntax(alternative) || !allowed(alternative) ||
				len(alternative) > maxGenericACMEURLBytes || alternative == certificateEndpoint {
				return nil, errors.New("MTC alternative is outside ACME origin or invalid")
			}
			for _, existing := range alternatives {
				if existing == alternative {
					return nil, errors.New("duplicate MTC alternative link")
				}
			}
			alternatives = append(alternatives, alternative)
		}
	}
	return alternatives, nil
}

func hasMTCAlternateRelation(relations string) (bool, error) {
	relationTypes, err := parseACMELinkRelations(relations)
	if err != nil {
		return false, err
	}
	for _, relation := range relationTypes {
		if strings.EqualFold(relation, acme.MTCOptionalAlternateRelation) {
			return true, nil
		}
	}
	return false, nil
}

func mtcLinkAppliesToCertificate(link string, base *url.URL,
	certificateEndpoint string,
) (bool, error) {
	closeIndex := strings.IndexByte(link, '>')
	if closeIndex < 0 {
		return false, errors.New("invalid MTC Link")
	}
	remainder := strings.TrimSpace(link[closeIndex+1:])
	if remainder == "" {
		return true, nil
	}
	parameters, err := splitACMELinkParameters(remainder[1:])
	if err != nil {
		return false, err
	}
	var anchorFound bool
	var anchor string
	for _, parameter := range parameters {
		name, rawValue, ok := strings.Cut(strings.TrimSpace(parameter), "=")
		name = strings.TrimSpace(name)
		if !ok || !strings.EqualFold(name, "anchor") {
			continue
		}
		if anchorFound {
			return false, errors.New("ambiguous MTC Link anchor")
		}
		anchorFound = true
		rawValue = strings.TrimSpace(rawValue)
		if strings.HasPrefix(rawValue, `"`) {
			rawValue, err = unquoteACMELinkValue(rawValue)
			if err != nil {
				return false, err
			}
		}
		if len(rawValue) > maxGenericACMEURLBytes ||
			hasACMEControlByte(rawValue) || strings.ContainsAny(rawValue, " \\<>\"#") {
			return false, errors.New("invalid MTC Link anchor")
		}
		parsed, err := url.Parse(rawValue)
		if err != nil {
			return false, errors.New("invalid MTC Link anchor")
		}
		anchor = rawValue
		if !parsed.IsAbs() {
			anchor = base.ResolveReference(parsed).String()
		}
	}
	return !anchorFound || anchor == certificateEndpoint, nil
}

func mtcRetryAfter(value string, now time.Time) time.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseUint(value, 10, 64); err == nil {
		if seconds == 0 || seconds > math.MaxInt64/uint64(time.Second) {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	date, err := http.ParseTime(value)
	if err != nil || !date.After(now) {
		return 0
	}
	return date.Sub(now)
}
