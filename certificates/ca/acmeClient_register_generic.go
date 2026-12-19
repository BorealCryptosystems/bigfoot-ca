// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

const (
	maxGenericACMEContacts   = 10
	maxGenericACMEContactLen = 512
	maxGenericACMEEABKIDLen  = 256
	maxGenericACMEEABKeyLen  = 1024
)

type genericRegistrationState uint8

const (
	registrationReady genericRegistrationState = iota
	registrationUncertain
	registrationSelected
)

// GenericACMERegistration contains an explicit account request. AgreedTermsURL
// must match the directory's advertised terms URL exactly. EABMACKey is the
// raw MAC key supplied by the CA out of band; the caller owns it and must not
// mutate it during this call. No field here is inferred from local MTC state.
type GenericACMERegistration struct {
	Contact        []string
	AgreedTermsURL string
	EABKeyID       string
	EABMACKey      []byte
}

// RegisterGenericACMEAccount sends one newAccount request. The caller must
// persist the account private key before calling. A network or response error
// may mean the account was created: recover with onlyReturnExisting using the
// same key, rather than generating a new key or repeating this mutation.
func (c *ACMEClient) RegisterGenericACMEAccount(config GenericACMERegistration) (*acme.Account, error) {
	return c.RegisterGenericACMEAccountContext(context.Background(), config)
}

// RegisterGenericACMEAccountContext performs registration with a cancelable request.
func (c *ACMEClient) RegisterGenericACMEAccountContext(ctx context.Context, config GenericACMERegistration) (*acme.Account, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("generic ACME client is not ready for account registration")
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if !c.strictResources || c.dir == nil || c.Key == nil ||
		c.acc != nil || c.kid != "" || c.dir.NewAccount == "" ||
		c.registrationState != registrationReady {
		return nil, errors.New("generic ACME client is not ready for account registration")
	}
	if err := c.validateResourceURL(c.dir.NewAccount); err != nil {
		return nil, err
	}
	if err := validateGenericACMEContacts(config.Contact); err != nil {
		return nil, err
	}
	terms := ""
	if c.dir.Meta != nil {
		terms = c.dir.Meta.TermsOfService
	}
	if terms != config.AgreedTermsURL {
		return nil, errors.New("ACME terms of service have not been explicitly accepted")
	}
	if (config.EABKeyID == "") != (len(config.EABMACKey) == 0) {
		return nil, errors.New("ACME external account key ID and MAC key are required together")
	}
	if c.dir.Meta != nil && c.dir.Meta.ExternalAccountRequired &&
		config.EABKeyID == "" {
		return nil, errors.New("ACME directory requires external account binding")
	}
	var binding *acmeAPI.ExternalAccountBinding
	if config.EABKeyID != "" {
		var err error
		binding, err = c.newGenericACMEBinding(config.EABKeyID, config.EABMACKey)
		if err != nil {
			return nil, err
		}
	}
	request := struct {
		Contact              []string                        `json:"contact,omitempty"`
		TermsOfServiceAgreed bool                            `json:"termsOfServiceAgreed,omitempty"`
		ExternalBinding      *acmeAPI.ExternalAccountBinding `json:"externalAccountBinding,omitempty"`
	}{
		Contact:              config.Contact,
		TermsOfServiceAgreed: terms != "",
		ExternalBinding:      binding,
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, errors.New("cannot encode ACME account registration")
	}
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	c.registrationState = registrationUncertain
	response, err := c.postWithAcceptContext(ctx, payload, c.dir.NewAccount, "application/json", withJWK(c))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return nil, c.readGenericACMEProblem(response)
	}
	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		return nil, errors.New("ACME account registration returned an unexpected status")
	}
	return c.selectGenericACMEAccount(response)
}

func validateGenericACMEContacts(values []string) error {
	if len(values) > maxGenericACMEContacts {
		return errors.New("too many ACME account contacts")
	}
	for _, value := range values {
		if value == "" || len(value) > maxGenericACMEContactLen {
			return errors.New("ACME account contact size is invalid")
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme == "" || parsed.Fragment != "" {
			return errors.New("ACME account contact URI is invalid")
		}
		if strings.EqualFold(parsed.Scheme, "mailto") &&
			(parsed.Opaque == "" || parsed.RawQuery != "" || parsed.ForceQuery ||
				strings.Contains(parsed.Opaque, ",")) {
			return errors.New("ACME mailto contact is invalid")
		}
	}
	return nil
}

func (c *ACMEClient) newGenericACMEBinding(kid string, macKey []byte) (*acmeAPI.ExternalAccountBinding, error) {
	if len(kid) == 0 || len(kid) > maxGenericACMEEABKIDLen ||
		len(macKey) < 32 || len(macKey) > maxGenericACMEEABKeyLen {
		return nil, errors.New("ACME external account binding parameters are invalid")
	}
	for _, character := range []byte(kid) {
		if character < 0x20 || character > 0x7e {
			return nil, errors.New("ACME external account key ID is not printable ASCII")
		}
	}
	publicKey, err := json.Marshal(c.Key.Public())
	if err != nil {
		return nil, errors.New("cannot encode ACME account public key")
	}
	options := new(jose.SignerOptions)
	options.WithHeader("kid", kid)
	options.WithHeader("url", c.dir.NewAccount)
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.HS256,
		Key:       macKey,
	}, options)
	if err != nil {
		return nil, errors.New("cannot initialize ACME external account binding")
	}
	signed, err := signer.Sign(publicKey)
	if err != nil {
		return nil, errors.New("cannot sign ACME external account binding")
	}
	serialized, err := serialize(signed)
	if err != nil {
		return nil, errors.New("cannot serialize ACME external account binding")
	}
	var binding acmeAPI.ExternalAccountBinding
	if err := json.Unmarshal([]byte(serialized), &binding); err != nil {
		return nil, errors.New("cannot encode ACME external account binding")
	}
	return &binding, nil
}
