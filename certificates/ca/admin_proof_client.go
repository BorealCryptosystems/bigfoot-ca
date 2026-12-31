// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
)

// WithAdminSLHProofV1 selects the versioned X.509 proof for the existing
// AdminClient methods. Input owns its signer; the client copies public DER
// and must not outlive that signer. No legacy admin token or mTLS identity
// is used. Each HTTP attempt obtains a fresh one-use proof.
func WithAdminSLHProofV1(input api.SLHProofV1ClientInput) ClientOption {
	return func(options *clientOptions) error {
		if options.slhAdminProof || len(input.AuthenticationLeafDER) == 0 ||
			input.Signer == nil || input.Issuer == "" || input.AuthorityID == "" ||
			input.Policy.BodyBytes <= 0 ||
			input.Policy.BodyBytes == int64(^uint64(0)>>1) ||
			input.Policy.ResponseBytes <= 0 ||
			input.Policy.ResponseBytes == int64(^uint64(0)>>1) {
			return errors.New("SLH admin proof client configuration is invalid")
		}
		proof := input
		proof.AuthenticationLeafDER = bytes.Clone(input.AuthenticationLeafDER)
		proof.PresentedDER = make([][]byte, len(input.PresentedDER))
		for index, der := range input.PresentedDER {
			proof.PresentedDER[index] = bytes.Clone(der)
		}
		previous := options.transportDecorator
		options.transportDecorator = func(base http.RoundTripper) http.RoundTripper {
			if previous != nil {
				base = previous(base)
			}
			return &slhAdminProofTransport{base: base, input: proof}
		}
		options.slhAdminProof = true
		return nil
	}
}

type slhAdminProofTransport struct {
	base  http.RoundTripper
	input api.SLHProofV1ClientInput
}

func (transport *slhAdminProofTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if transport == nil || transport.base == nil || request == nil ||
		request.URL == nil || request.URL.Scheme != "https" ||
		request.URL.Host == "" || request.URL.User != nil {
		return nil, errors.New("SLH admin proof requires a trusted HTTPS endpoint")
	}
	route, parameters, err := slhAdminProofRoute(request)
	if err != nil {
		return nil, err
	}
	var application json.RawMessage = []byte(`{}`)
	if request.Method == http.MethodPost || request.Method == http.MethodPut ||
		request.Method == http.MethodPatch {
		if request.Body == nil || request.Header.Get("Content-Encoding") != "" {
			return nil, errors.New("SLH admin proof mutation body is invalid")
		}
		encoded, readErr := io.ReadAll(io.LimitReader(request.Body,
			transport.input.Policy.BodyBytes+1))
		closeErr := request.Body.Close()
		if readErr != nil || closeErr != nil || len(encoded) == 0 ||
			int64(len(encoded)) > transport.input.Policy.BodyBytes {
			return nil, errors.New("SLH admin proof mutation body exceeds its limit")
		}
		application = encoded
	}
	if (request.Method == http.MethodGet || request.Method == http.MethodDelete) &&
		(request.ContentLength > 0 ||
			request.Body != nil && request.Body != http.NoBody ||
			request.Header.Get("Content-Encoding") != "") {
		return nil, errors.New("SLH admin proof target must not carry a body")
	}
	proof := transport.input
	proof.Operation = "admin"
	proof.Method = request.Method
	proof.Route = route
	proof.Parameters = parameters
	proof.Request = application
	proof.Now = time.Now().UTC()
	body, err := api.BuildSLHProofV1Envelope(proof)
	if err != nil {
		return nil, err
	}
	if request.Method == http.MethodGet || request.Method == http.MethodDelete {
		return transport.exchangeHandleAndSend(request, body)
	}
	forward := request.Clone(request.Context())
	forward.Header = request.Header.Clone()
	forward.Header.Del("Authorization")
	forward.Header.Set("Content-Type", api.SLHProofV1MediaType)
	forward.Body = io.NopCloser(bytes.NewReader(body))
	forward.ContentLength = int64(len(body))
	forward.GetBody = nil
	return transport.sendBounded(forward)
}

func (transport *slhAdminProofTransport) exchangeHandleAndSend(
	request *http.Request, proof []byte,
) (*http.Response, error) {
	exchangeURL := *request.URL
	exchangeURL.Path = "/admin/auth/proof"
	exchangeURL.RawPath = ""
	exchangeURL.RawQuery = ""
	exchangeURL.Fragment = ""
	exchange, err := http.NewRequestWithContext(request.Context(),
		http.MethodPost, exchangeURL.String(), bytes.NewReader(proof))
	if err != nil {
		return nil, errors.New("SLH admin proof exchange cannot be created")
	}
	exchange.Header.Set("Content-Type", api.SLHProofV1MediaType)
	exchange.Header.Set("User-Agent", UserAgent)
	response, err := transport.sendBounded(exchange)
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= http.StatusBadRequest && response.StatusCode <= 599 {
		// Authentication failed before the business request was sent. Preserve
		// the bounded server response for the caller's usual error decoder,
		// including its HTTP status and request reference. The caller owns Body.
		return response, nil
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		return nil, errors.New("SLH admin proof exchange was refused")
	}
	var result struct {
		Handle  string    `json:"handle"`
		Expires time.Time `json:"expires"`
	}
	decoder := json.NewDecoder(response.Body)
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF ||
		result.Expires.Before(time.Now()) || result.Handle == "" {
		return nil, errors.New("SLH admin proof exchange response is invalid")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(result.Handle)
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("SLH admin proof handle is invalid")
	}
	forward := request.Clone(request.Context())
	forward.Header = request.Header.Clone()
	forward.Header.Set("Authorization", "Bearer "+result.Handle)
	forward.Body = http.NoBody
	forward.ContentLength = 0
	forward.GetBody = nil
	return transport.sendBounded(forward)
}

func (transport *slhAdminProofTransport) sendBounded(request *http.Request) (*http.Response, error) {
	response, err := transport.base.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	limit := transport.input.Policy.ResponseBytes
	if limit <= 0 || limit == int64(^uint64(0)>>1) {
		response.Body.Close()
		return nil, errors.New("SLH admin proof response limit is invalid")
	}
	encoded, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || int64(len(encoded)) > limit {
		return nil, errors.New("SLH admin proof response exceeds its limit")
	}
	response.Body = io.NopCloser(bytes.NewReader(encoded))
	response.ContentLength = int64(len(encoded))
	return response, nil
}

type slhAdminRoutePattern struct {
	method  string
	pattern string
}

var slhAdminRoutePatterns = []slhAdminRoutePattern{
	{"POST", "/issuer-plans"}, {"GET", "/issuer-plans/{id}"}, {"POST", "/issuer-plans/{id}/import"}, {"POST", "/issuer-plans/{id}/apply"},
	{"GET", "/issuer-revisions/current"},
	{"POST", "/issuer-revisions/validate"},
	{"POST", "/issuer-revisions/activate"},
	{"GET", "/key-impacts/{id}"},
	{"GET", "/issuances/{id}/status"},
	{"GET", "/provisioners/{name}"}, {"GET", "/provisioners"},
	{"POST", "/provisioners"}, {"PUT", "/provisioners/{name}"},
	{"DELETE", "/provisioners/{name}"},
	{"GET", "/admins/{id}"}, {"GET", "/admins"},
	{"POST", "/admins"}, {"PATCH", "/admins/{id}"},
	{"DELETE", "/admins/{id}"},
	{"GET", "/acme/eab/{provisionerName}/{reference}"},
	{"GET", "/acme/eab/{provisionerName}"},
	{"POST", "/acme/eab/{provisionerName}"},
	{"DELETE", "/acme/eab/{provisionerName}/{id}"},
	{"GET", "/policy"}, {"POST", "/policy"},
	{"PUT", "/policy"}, {"DELETE", "/policy"},
	{"GET", "/provisioners/{provisionerName}/policy"},
	{"POST", "/provisioners/{provisionerName}/policy"},
	{"PUT", "/provisioners/{provisionerName}/policy"},
	{"DELETE", "/provisioners/{provisionerName}/policy"},
	{"GET", "/acme/policy/{provisionerName}/reference/{reference}"},
	{"GET", "/acme/policy/{provisionerName}/key/{keyID}"},
	{"POST", "/acme/policy/{provisionerName}/reference/{reference}"},
	{"POST", "/acme/policy/{provisionerName}/key/{keyID}"},
	{"PUT", "/acme/policy/{provisionerName}/reference/{reference}"},
	{"PUT", "/acme/policy/{provisionerName}/key/{keyID}"},
	{"DELETE", "/acme/policy/{provisionerName}/reference/{reference}"},
	{"DELETE", "/acme/policy/{provisionerName}/key/{keyID}"},
	{"POST", "/provisioners/{provisionerName}/webhooks"},
	{"PUT", "/provisioners/{provisionerName}/webhooks/{webhookName}"},
	{"DELETE", "/provisioners/{provisionerName}/webhooks/{webhookName}"},
}

func slhAdminProofRoute(request *http.Request) (string, map[string]string, error) {
	invalid := errors.New("SLH admin proof route or parameters are invalid")
	if request == nil || request.URL == nil ||
		!strings.HasPrefix(request.URL.Path, "/admin/") ||
		strings.Contains(strings.ToLower(request.URL.EscapedPath()), "%2f") {
		return "", nil, invalid
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		return "", nil, invalid
	}
	for _, values := range query {
		if len(values) != 1 {
			return "", nil, invalid
		}
	}
	actual := strings.Split(strings.TrimPrefix(request.URL.Path, "/admin"), "/")
	for _, route := range slhAdminRoutePatterns {
		if request.Method != route.method {
			continue
		}
		parts := strings.Split(route.pattern, "/")
		if len(parts) != len(actual) {
			continue
		}
		parameters := map[string]string{"query": query.Encode()}
		matched := true
		for index, part := range parts {
			if actual[index] == "" && index != 0 {
				matched = false
				break
			}
			if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
				if actual[index] == "." || actual[index] == ".." {
					matched = false
					break
				}
				parameters["path:"+part[1:len(part)-1]] = actual[index]
			} else if part != actual[index] {
				matched = false
				break
			}
		}
		if matched {
			return "admin:" + strings.ToLower(request.Method) + ":" + route.pattern,
				parameters, nil
		}
	}
	return "", nil, invalid
}
