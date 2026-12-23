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

func poPAccountScope(account *acme.Account, provisionerID string) bool {
	return account != nil && account.ID != "" && provisionerID != "" &&
		account.ProvisionerID == provisionerID
}

func validatePoPChallenge(ctx context.Context, db acme.DB,
	authenticated *acme.Account, provisionerID, authorizationID string,
	challenge *acme.Challenge, payload []byte,
) (*acme.Challenge, error) {
	if !poPAccountScope(authenticated, provisionerID) || challenge == nil || challenge.Type != acme.POP01 ||
		challenge.AccountID != authenticated.ID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP challenge is not owned by this account")
	}
	account, err := db.GetAccount(ctx, authenticated.ID)
	if err != nil || !poPAccountScope(account, provisionerID) ||
		account.ID != authenticated.ID || account.Status != acme.StatusValid {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"PoP account is inactive or belongs to another provisioner")
	}
	if len(payload) == 0 {
		return challenge, nil
	}
	fields, err := decodeUniqueJSONObject(payload)
	if err != nil {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"PoP challenge expects a JSON object")
	}
	raw, ok := fields["proof"]
	if !ok {
		return nil, acme.NewError(acme.ErrorMalformedType,
			"PoP challenge proof is missing")
	}
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err != nil || len(encoded) != base64.RawURLEncoding.EncodedLen(32) {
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
	verified, err := store.VerifyPoPChallenge(ctx, authenticated,
		authorizationID, challenge.ID, proof)
	if err != nil {
		return nil, err
	}
	if verified == nil {
		return nil, errors.New("PoP storage returned no challenge")
	}
	return verified, nil
}
