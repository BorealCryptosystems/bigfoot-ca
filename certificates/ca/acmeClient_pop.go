// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

func (c *ACMEClient) supportsPoP() bool {
	return c != nil && c.dir != nil && c.dir.Meta != nil && c.dir.Meta.PopSupported
}

// checkPoPNewOrder checks the exact bytes to be signed. It does not
// re-serialize the request or attempt a fallback to a CSR.
func (c *ACMEClient) checkPoPNewOrder(raw []byte) (*acmeAPI.NewOrderRequest, error) {
	if c == nil || c.dir == nil {
		return nil, errors.New("ACME directory unavailable")
	}
	if len(raw) > maxGenericACMEJSONBytes {
		return nil, errors.New("ACME order request is too large")
	}
	request, err := acmeAPI.DecodeNewOrderRequest(raw)
	if err != nil {
		return nil, errors.New("invalid ACME order request")
	}
	if request.PopKey == "" {
		for _, identifier := range request.Identifiers {
			if identifier.Type == acme.PoP {
				return nil, errors.New("missing PoP key")
			}
		}
		return nil, nil
	}
	if !c.supportsPoP() {
		return nil, errors.New("ACME directory does not advertise PoP-01")
	}
	if err := rejectDuplicateACMEJSONFields(raw, acmeOrderObject); err != nil {
		return nil, err
	}
	if err := request.Validate(); err != nil {
		return nil, err
	}
	return request, nil
}

// PoP has one wire dialect. Validate its response even for callers
// that did not request strict parsing of ordinary CSR resource responses.
func readPoPOrderResponse(response *http.Response, status int, order *acme.Order) error {
	if response == nil || response.StatusCode != status {
		return errors.New("unexpected ACME PoP response status")
	}
	return readStrictACMEJSON(response, order)
}

func matchesPoPNewOrder(request *acmeAPI.NewOrderRequest, order *acme.Order) bool {
	if !validACMENewOrderResponse(order) || order.PopKey != request.PopKey ||
		len(order.Identifiers) != len(request.Identifiers) ||
		len(order.AuthorizationURLs) != len(order.Identifiers) {
		return false
	}
	counts := make(map[acme.Identifier]int, len(order.Identifiers))
	for _, id := range request.Identifiers {
		counts[id]++
	}
	for _, id := range order.Identifiers {
		if counts[id] == 0 {
			return false
		}
		counts[id]--
	}
	return true
}

// ValidateKEMChallenge binds the response to the local key, the raw JWS
// payload and the challenge. An HTTP 200 with an invalid challenge is a
// failed proof, not a transport failure or permission to try again.
func (c *ACMEClient) ValidateKEMChallenge(ch *acme.Challenge, key *mlkem.PrivateKey, rawNewOrder []byte) error {
	return c.ValidateKEMChallengeContext(context.Background(), ch, key, rawNewOrder)
}

// ValidateKEMChallengeContext runs ValidateKEMChallenge with cancellation covering nonce acquisition and the signed request.
func (c *ACMEClient) ValidateKEMChallengeContext(ctx context.Context, ch *acme.Challenge, key *mlkem.PrivateKey, rawNewOrder []byte) error {
	if err := validateACMERequestContext(ctx); err != nil {
		return err
	}
	if !c.supportsPoP() || ch == nil || ch.Type != acme.POP01 ||
		ch.Status != acme.StatusPending || ch.URL == "" || key == nil {
		return errors.New("invalid ACME PoP challenge")
	}
	request, err := c.checkPoPNewOrder(rawNewOrder)
	if err != nil || request == nil || request.PopKey != ch.Key {
		return errors.New("PoP challenge does not match the order")
	}
	public, err := key.PublicKey()
	if err != nil {
		return err
	}
	spki, err := mlkem.MarshalSPKI(public)
	if err != nil || base64.RawURLEncoding.EncodeToString(spki) != ch.Key {
		return errors.New("PoP challenge does not match the local subject key")
	}
	size := key.Profile().CiphertextSize()
	if size <= 0 || len(ch.ChallengeCiphertext) != base64.RawURLEncoding.EncodedLen(size) ||
		strings.ContainsAny(ch.ChallengeCiphertext, "\r\n") {
		return errors.New("invalid PoP ciphertext size")
	}
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(ch.ChallengeCiphertext)
	if err != nil || len(ciphertext) != size {
		return errors.New("invalid PoP ciphertext")
	}
	proof, err := popkem.ClientProof(key, ciphertext, rawNewOrder)
	if err != nil {
		return err
	}
	defer clear(proof)
	payload := []byte(`{"proof":"`)
	payload = base64.RawURLEncoding.AppendEncode(payload, proof)
	payload = append(payload, '"', '}')
	defer clear(payload)
	response, err := c.postWithAcceptContext(ctx, payload, ch.URL, "", withKid(c))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return c.readACMEMutationProblemResponse(response)
	}
	var result acme.Challenge
	if response.StatusCode != http.StatusOK || readStrictACMEJSON(response, &result) != nil ||
		result.Type != acme.POP01 || result.URL != ch.URL {
		return &ACMEMutationOutcomeUncertainError{}
	}
	switch result.Status {
	case acme.StatusValid:
		return nil
	case acme.StatusInvalid:
		if result.Error != nil && result.Error.Type == "urn:ietf:params:acme:error:badPoP" {
			return errors.New("ACME challenge failed: badPoP")
		}
		return errors.New("ACME PoP challenge is invalid")
	default:
		return &ACMEMutationOutcomeUncertainError{}
	}
}
