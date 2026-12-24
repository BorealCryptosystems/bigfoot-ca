// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// ACMEAuthorizationCreationUncertainError means a newAuthz POST may have
// reached the CA. AuthorizationURL is present only for a single approved
// Location. A caller must inspect it; repeating newAuthz is not automatic.
type ACMEAuthorizationCreationUncertainError struct {
	AuthorizationURL string
	cause            error
}

func (*ACMEAuthorizationCreationUncertainError) Error() string {
	return "ACME preauthorization outcome is uncertain"
}

func (e *ACMEAuthorizationCreationUncertainError) Unwrap() error {
	return e.cause
}

// GetGenericAuthorizationContext reads a known authorization using the
// selected account. The returned ID is the exact approved resource URL.
func (c *ACMEClient) GetGenericAuthorizationContext(ctx context.Context,
	endpoint string,
) (*acme.Authorization, error) {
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
	return c.readGenericAuthorization(response, http.StatusOK, endpoint)
}

// DeactivateGenericAuthorizationContext performs RFC 8555 §7.5.2 with no
// automatic retry. An unknown transport or response outcome remains unknown.
func (c *ACMEClient) DeactivateGenericAuthorizationContext(ctx context.Context,
	endpoint string,
) (*acme.Authorization, error) {
	if err := c.requireGenericAuthorizationAccount(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := c.validateResourceURL(endpoint); err != nil {
		return nil, err
	}
	response, err := c.postWithAcceptContext(ctx,
		[]byte(`{"status":"deactivated"}`), endpoint,
		"application/json", withKid(c))
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= http.StatusBadRequest {
		defer response.Body.Close()
		return nil, c.readACMEMutationProblemResponse(response)
	}
	authorization, err := c.readGenericAuthorization(response,
		http.StatusOK, endpoint)
	if err != nil || authorization.Status != acme.StatusDeactivated {
		return nil, &ACMEMutationOutcomeUncertainError{cause: err}
	}
	return authorization, nil
}

// PreauthorizeGenericDNSContext uses optional newAuthz only when advertised.
// The caller must persist an intent before invoking this mutation.
func (c *ACMEClient) PreauthorizeGenericDNSContext(ctx context.Context,
	domain string,
) (*acme.Authorization, error) {
	if err := c.requireGenericAuthorizationAccount(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if !validGenericACMEDNSName(domain) || c.dir.NewAuthz == "" {
		return nil, errors.New("ACME preauthorization is unavailable or DNS name is invalid")
	}
	if err := c.validateResourceURL(c.dir.NewAuthz); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(struct {
		Identifier acme.Identifier `json:"identifier"`
	}{Identifier: acme.Identifier{Type: acme.DNS, Value: domain}})
	if err != nil {
		return nil, err
	}
	response, err := c.postWithAcceptContext(ctx, payload, c.dir.NewAuthz,
		"application/json", withKid(c))
	if err != nil {
		var uncertain *ACMEMutationOutcomeUncertainError
		if errors.As(err, &uncertain) {
			return nil, &ACMEAuthorizationCreationUncertainError{cause: err}
		}
		return nil, err
	}
	defer response.Body.Close()
	knownURL := ""
	if len(response.Header.Values("Location")) == 1 {
		knownURL, _ = c.resolveACMEResourceReference(c.dir.NewAuthz,
			response.Header.Get("Location"))
	}
	if response.StatusCode >= http.StatusBadRequest {
		responseErr := c.readACMEMutationProblemResponse(response)
		var uncertain *ACMEMutationOutcomeUncertainError
		if errors.As(responseErr, &uncertain) {
			return nil, &ACMEAuthorizationCreationUncertainError{
				AuthorizationURL: knownURL, cause: responseErr,
			}
		}
		return nil, responseErr
	}
	if knownURL == "" {
		return nil, &ACMEAuthorizationCreationUncertainError{}
	}
	authorization, err := c.readGenericAuthorization(response,
		http.StatusCreated, knownURL)
	if err != nil || authorization.Identifier.Type != acme.DNS ||
		authorization.Identifier.Value != domain {
		return nil, &ACMEAuthorizationCreationUncertainError{
			AuthorizationURL: knownURL, cause: err,
		}
	}
	return authorization, nil
}

func (c *ACMEClient) requireGenericAuthorizationAccount(ctx context.Context) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if c == nil {
		return errors.New("generic ACME authorization client is unavailable")
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return err
	}
	if err := c.requireSelectedGenericAccount(); err != nil ||
		c.acc.Status != acme.StatusValid || c.genericInactive.Load() {
		c.accountOperationMu.Unlock()
		return errors.New("generic ACME account is not active")
	}
	return nil
}

func (c *ACMEClient) readGenericAuthorization(response *http.Response,
	wantStatus int, endpoint string,
) (*acme.Authorization, error) {
	var authorization acme.Authorization
	if err := c.readACMESuccessJSON(response, wantStatus, &authorization); err != nil {
		return nil, err
	}
	if !validACMEAuthorizationResponse(&authorization) ||
		!c.supportsAuthorizationIdentifier(authorization.Identifier) ||
		len(authorization.Challenges) > 32 {
		return nil, errors.New("ACME authorization response is invalid")
	}
	seen := make(map[string]struct{}, len(authorization.Challenges))
	for _, challenge := range authorization.Challenges {
		if challenge == nil || challenge.URL == "" {
			return nil, errors.New("ACME authorization challenge is invalid")
		}
		resolved, err := c.resolveACMEResourceReference(endpoint,
			challenge.URL)
		if err != nil {
			return nil, errors.New("ACME authorization challenge URL is invalid")
		}
		if _, duplicate := seen[resolved]; duplicate {
			return nil, errors.New("ACME authorization has duplicate challenges")
		}
		seen[resolved] = struct{}{}
		challenge.URL = resolved
	}
	authorization.ID = endpoint
	return &authorization, nil
}

func validGenericACMEDNSName(name string) bool {
	if len(name) < 3 || len(name) > 253 ||
		strings.ToLower(name) != name || !strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character != '-' && (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') {
				return false
			}
		}
	}
	return true
}
