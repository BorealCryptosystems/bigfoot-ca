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
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
)

const maxGenericACMEIdentifiers = 100
const maxGenericACMEAuthorizations = 100

// NewGenericOrderContext sends one newOrder request using the CA default
// profile. The caller persists an intent first and must not repeat an uncertain
// request.
func (c *ACMEClient) NewGenericOrderContext(ctx context.Context,
	identifiers []acme.Identifier, replaces string,
) (*acme.Order, error) {
	return c.NewGenericOrderWithProfileContext(ctx, identifiers, replaces, "")
}

// NewGenericOrderWithProfileContext sends an explicitly advertised certificate
// profile in the signed newOrder payload. The caller persists the exact profile
// with its intent before calling and must not repeat an uncertain request.
func (c *ACMEClient) NewGenericOrderWithProfileContext(ctx context.Context,
	identifiers []acme.Identifier, replaces, profile string,
) (*acme.Order, error) {
	if err := c.requireGenericAuthorizationAccount(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if len(identifiers) == 0 || len(identifiers) > maxGenericACMEIdentifiers ||
		c.dir.NewOrder == "" || c.validateResourceURL(c.dir.NewOrder) != nil {
		return nil, errors.New("ACME newOrder request is invalid")
	}
	seen := make(map[string]bool, len(identifiers))
	for _, identifier := range identifiers {
		if identifier.Type != acme.DNS ||
			!validGenericACMEDNSIdentifier(identifier.Value) ||
			seen[identifier.Value] {
			return nil, errors.New("ACME order identifier is invalid")
		}
		seen[identifier.Value] = true
	}
	if replaces != "" && len(replaces) > 2048 {
		return nil, errors.New("ACME replaces value is invalid")
	}
	if profile != "" {
		if !validGenericCertificateProfile(profile) || c.dir.Meta == nil ||
			c.dir.Meta.Profiles[profile] == "" {
			return nil, errors.New("ACME certificate profile is not advertised")
		}
	}
	payload, err := newGenericOrderPayload(identifiers, replaces, profile)
	if err != nil {
		return nil, err
	}
	response, err := c.postWithAcceptContext(ctx, payload, c.dir.NewOrder,
		"application/json", withKid(c))
	if err != nil {
		var uncertain *ACMEMutationOutcomeUncertainError
		if errors.As(err, &uncertain) {
			return nil, &ACMEOrderCreationUncertainError{cause: err}
		}
		return nil, err
	}
	defer response.Body.Close()
	knownURL := ""
	if len(response.Header.Values("Location")) == 1 {
		knownURL, _ = c.resolveACMEResourceReference(c.dir.NewOrder,
			response.Header.Get("Location"))
	}
	if response.StatusCode >= http.StatusBadRequest {
		problem := c.readACMEMutationProblemResponse(response)
		var uncertain *ACMEMutationOutcomeUncertainError
		if errors.As(problem, &uncertain) {
			return nil, &ACMEOrderCreationUncertainError{
				OrderURL: knownURL, cause: problem,
			}
		}
		return nil, problem
	}
	if knownURL == "" {
		return nil, &ACMEOrderCreationUncertainError{}
	}
	order, err := c.readGenericOrder(response, http.StatusCreated, knownURL)
	if err != nil || !sameGenericOrderIdentifiers(order, identifiers) ||
		profile != "" && order.Profile != profile ||
		(order.Status != acme.StatusPending && order.Status != acme.StatusReady) {
		return nil, &ACMEOrderCreationUncertainError{OrderURL: knownURL, cause: err}
	}
	return order, nil
}

func validGenericCertificateProfile(profile string) bool {
	if len(profile) == 0 || len(profile) > 64 {
		return false
	}
	for _, character := range profile {
		if (character < 'a' || character > 'z') &&
			(character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

func newGenericOrderPayload(identifiers []acme.Identifier,
	replaces, profile string,
) ([]byte, error) {
	return json.Marshal(struct {
		Identifiers []acme.Identifier `json:"identifiers"`
		Replaces    string            `json:"replaces,omitempty"`
		Profile     string            `json:"profile,omitempty"`
	}{Identifiers: identifiers, Replaces: replaces, Profile: profile})
}

func (c *ACMEClient) GetGenericOrderContext(ctx context.Context,
	endpoint string,
) (*acme.Order, error) {
	if err := c.requireGenericAuthorizationAccount(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := c.validateResourceURL(endpoint); err != nil {
		return nil, err
	}
	response, err := c.postWithAcceptContext(ctx, nil, endpoint,
		"application/json", withKid(c))
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= http.StatusBadRequest {
		defer response.Body.Close()
		return nil, c.readGenericACMEProblem(response)
	}
	return c.readGenericOrder(response, http.StatusOK, endpoint)
}

func (c *ACMEClient) FinalizeGenericOrderContext(ctx context.Context,
	orderURL, finalizeURL string, csrDER []byte,
) (*acme.Order, error) {
	if err := c.requireGenericAuthorizationAccount(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if len(csrDER) == 0 || len(csrDER) > 1<<20 ||
		c.validateResourceURL(orderURL) != nil ||
		c.validateResourceURL(finalizeURL) != nil {
		return nil, errors.New("ACME finalize request is invalid")
	}
	payload, err := json.Marshal(acmeAPI.FinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	})
	if err != nil {
		return nil, err
	}
	response, err := c.postWithAcceptContext(ctx, payload, finalizeURL,
		"application/json", withKid(c))
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= http.StatusBadRequest {
		defer response.Body.Close()
		return nil, c.readACMEMutationProblemResponse(response)
	}
	order, err := c.readGenericOrder(response, http.StatusOK, orderURL)
	if err != nil {
		return nil, &ACMEMutationOutcomeUncertainError{cause: err}
	}
	return order, nil
}

func (c *ACMEClient) GetGenericChallengeContext(ctx context.Context,
	endpoint string,
) (*acme.Challenge, error) {
	return c.genericChallengeRequest(ctx, endpoint, nil, false)
}

// GetGenericCertificateContext retrieves a classical PEM chain. Trust and
// subject verification remain the caller's responsibility.
func (c *ACMEClient) GetGenericCertificateContext(ctx context.Context,
	endpoint string,
) (*x509.Certificate, []*x509.Certificate, error) {
	if err := c.requireGenericAuthorizationAccount(ctx); err != nil {
		return nil, nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := c.validateResourceURL(endpoint); err != nil {
		return nil, nil, err
	}
	response, err := c.postWithAcceptContext(ctx, nil, endpoint,
		"application/pem-certificate-chain", withKid(c))
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return nil, nil, c.readGenericACMEProblem(response)
	}
	if !validACMECertificateResponse(response) {
		return nil, nil, errors.New("ACME certificate response is invalid")
	}
	body, err := readLimitedClientBody(response.Body, maxClientResponseBytes)
	if err != nil {
		return nil, nil, err
	}
	if !validGenericPEMChainFraming(body) {
		return nil, nil, errors.New("ACME certificate chain framing is invalid")
	}
	return parseACMECertificatePEM(body)
}

func validGenericPEMChainFraming(body []byte) bool {
	remaining := bytes.TrimSpace(body)
	count := 0
	for len(remaining) != 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return false
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" ||
			len(block.Headers) != 0 || len(block.Bytes) == 0 {
			return false
		}
		count++
		if count > 16 {
			return false
		}
		remaining = bytes.TrimSpace(rest)
	}
	return count > 0
}

func (c *ACMEClient) ActivateGenericChallengeContext(ctx context.Context,
	endpoint string,
) (*acme.Challenge, error) {
	return c.genericChallengeRequest(ctx, endpoint, []byte("{}"), true)
}

func (c *ACMEClient) genericChallengeRequest(ctx context.Context,
	endpoint string, payload []byte, mutation bool,
) (*acme.Challenge, error) {
	if err := c.requireGenericAuthorizationAccount(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := c.validateResourceURL(endpoint); err != nil {
		return nil, err
	}
	response, err := c.postWithAcceptContext(ctx, payload, endpoint,
		"application/json", withKid(c))
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= http.StatusBadRequest {
		defer response.Body.Close()
		if mutation {
			return nil, c.readACMEMutationProblemResponse(response)
		}
		return nil, c.readGenericACMEProblem(response)
	}
	var challenge acme.Challenge
	if err := c.readACMESuccessJSON(response, http.StatusOK, &challenge); err != nil {
		if mutation {
			return nil, &ACMEMutationOutcomeUncertainError{cause: err}
		}
		return nil, err
	}
	resolved, err := c.resolveACMEResourceReference(endpoint, challenge.URL)
	if err != nil || resolved != endpoint || !validACMEChallengeResponse(&challenge) {
		if mutation {
			return nil, &ACMEMutationOutcomeUncertainError{cause: err}
		}
		return nil, errors.New("ACME challenge response is invalid")
	}
	challenge.URL = endpoint
	return &challenge, nil
}

func (c *ACMEClient) readGenericOrder(response *http.Response,
	wantStatus int, endpoint string,
) (*acme.Order, error) {
	var order acme.Order
	if err := c.readACMESuccessJSON(response, wantStatus, &order); err != nil {
		return nil, err
	}
	if !validACMEOrderSnapshot(&order) ||
		len(order.Identifiers) > maxGenericACMEIdentifiers ||
		len(order.AuthorizationURLs) > maxGenericACMEAuthorizations {
		return nil, errors.New("ACME order response is invalid")
	}
	identifierSeen := make(map[string]bool, len(order.Identifiers))
	for _, identifier := range order.Identifiers {
		if identifier.Type != acme.DNS ||
			!validGenericACMEDNSIdentifier(identifier.Value) ||
			identifierSeen[identifier.Value] {
			return nil, errors.New("ACME order identifier is invalid")
		}
		identifierSeen[identifier.Value] = true
	}
	seen := make(map[string]bool, len(order.AuthorizationURLs))
	for index, reference := range order.AuthorizationURLs {
		resolved, err := c.resolveACMEResourceReference(endpoint, reference)
		if err != nil || seen[resolved] {
			return nil, errors.New("ACME authorization URL is invalid")
		}
		seen[resolved] = true
		order.AuthorizationURLs[index] = resolved
	}
	resolvedFinalize, err := c.resolveACMEResourceReference(endpoint, order.FinalizeURL)
	if err != nil {
		return nil, errors.New("ACME finalize URL is invalid")
	}
	order.FinalizeURL = resolvedFinalize
	if order.CertificateURL != "" {
		resolvedCertificate, err := c.resolveACMEResourceReference(endpoint,
			order.CertificateURL)
		if err != nil {
			return nil, errors.New("ACME certificate URL is invalid")
		}
		order.CertificateURL = resolvedCertificate
	}
	order.ID = endpoint
	return &order, nil
}

func sameGenericOrderIdentifiers(order *acme.Order,
	expected []acme.Identifier,
) bool {
	if order == nil || len(order.Identifiers) != len(expected) {
		return false
	}
	seen := make(map[string]bool, len(expected))
	for _, identifier := range expected {
		seen[identifier.Value] = true
	}
	for _, identifier := range order.Identifiers {
		if identifier.Type != acme.DNS || !seen[identifier.Value] {
			return false
		}
		delete(seen, identifier.Value)
	}
	return len(seen) == 0
}

func validGenericACMEDNSIdentifier(name string) bool {
	if strings.HasPrefix(name, "*.") {
		name = strings.TrimPrefix(name, "*.")
	}
	return validGenericACMEDNSName(name)
}
