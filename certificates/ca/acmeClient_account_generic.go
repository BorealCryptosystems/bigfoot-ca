// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// RecoverExistingACMEAccount looks up the current key with the RFC 8555
// onlyReturnExisting request. It never asks the server to create an account.
// An uncertain network result leaves this client without a selected account.
func (c *ACMEClient) RecoverExistingACMEAccount() (*acme.Account, error) {
	return c.RecoverExistingACMEAccountContext(context.Background())
}

// RecoverExistingACMEAccountContext performs the lookup with a cancelable request.
func (c *ACMEClient) RecoverExistingACMEAccountContext(ctx context.Context) (*acme.Account, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("ACME client is not ready for account recovery")
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c.dir == nil || c.Key == nil || c.kid != "" || c.acc != nil {
		return nil, errors.New("ACME client is not ready for account recovery")
	}
	if c.dir.NewAccount == "" {
		return nil, errors.New("ACME directory has no newAccount endpoint")
	}
	payload := []byte(`{"onlyReturnExisting":true}`)
	response, err := c.postWithAcceptContext(ctx, payload, c.dir.NewAccount, "application/json", withJWK(c))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return nil, c.readGenericACMEProblem(response)
	}
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("ACME account recovery returned an unexpected status")
	}
	return c.selectGenericACMEAccountStatus(response, true)
}

func (c *ACMEClient) selectGenericACMEAccount(response *http.Response) (*acme.Account, error) {
	return c.selectGenericACMEAccountStatus(response, false)
}

func (c *ACMEClient) selectGenericACMEAccountStatus(response *http.Response, allowInactive bool) (*acme.Account, error) {
	locations := response.Header.Values("Location")
	if len(locations) != 1 {
		return nil, errors.New("ACME account response has an ambiguous Location")
	}
	accountURL := locations[0]
	if err := c.validateAccountURL(accountURL); err != nil {
		return nil, err
	}
	var account acme.Account
	if err := readStrictACMEJSON(response, &account); err != nil {
		return nil, err
	}
	if account.Status != acme.StatusValid &&
		(!allowInactive || (account.Status != acme.StatusDeactivated && account.Status != acme.StatusRevoked)) {
		return nil, errors.New("ACME account is not valid")
	}
	if !c.validAccountOrdersURL(account.OrdersURL) {
		return nil, errors.New("ACME account orders URL is outside approved origins")
	}
	if err := c.storeGenericACMEAccount(&account); err != nil {
		return nil, err
	}
	c.kid = accountURL
	c.registrationState = registrationSelected
	return &account, nil
}

func (c *ACMEClient) validateAccountURL(value string) error {
	if value == "" || len(value) > maxGenericACMEURLBytes {
		return errors.New("ACME account response has no valid Location")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Path == "" {
		return errors.New("ACME account Location is invalid")
	}
	if err := c.validateResourceURL(value); err != nil {
		return errors.New("ACME account Location is outside approved origins")
	}
	return nil
}

func (c *ACMEClient) validAccountOrdersURL(value string) bool {
	if value == "" {
		return c.allowMissingAccountOrders
	}
	return validACMEAccountOrdersURL(value) &&
		c.validateResourceURL(value) == nil
}
