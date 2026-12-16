// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

func validatePoPChallenge(ctx context.Context, db acme.DB,
	accountID, provisionerID, provisionerName, authorizationID string,
	challenge *acme.Challenge, payload []byte,
) (*acme.Challenge, error) {
	if challenge == nil || challenge.Type != acme.POP01 ||
		challenge.AccountID != accountID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP challenge is not owned by this account")
	}
	account, err := db.GetAccount(ctx, accountID)
	if err != nil || account.Status != acme.StatusValid ||
		!(account.ProvisionerID == provisionerID ||
			account.ProvisionerID == "" &&
				account.ProvisionerName == provisionerName) {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP account is inactive or belongs to another provisioner")
	}
	if len(payload) == 0 {
		return challenge, nil
	}
	fields, err := decodeUniqueJSONObject(payload)
	if err != nil || len(fields) != 1 {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"PoP challenge expects one proof field")
	}
	raw, ok := fields["proof"]
	if !ok {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"PoP challenge proof is missing")
	}
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err != nil || encoded == "" {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"PoP challenge proof is invalid")
	}
	proof, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(proof) != 32 {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"PoP challenge proof encoding is invalid")
	}
	defer clear(proof)
	store, ok := db.(acme.PoPOrderStore)
	if !ok {
		return nil, acme.NewError(acme.ErrorNotImplementedType,
			"ACME PoP storage is unavailable")
	}
	verified, err := store.VerifyPoPChallenge(ctx, accountID,
		authorizationID, challenge.ID, proof)
	if err != nil {
		return nil, err
	}
	if verified == nil {
		return nil, errors.New("PoP storage returned no challenge")
	}
	return verified, nil
}
