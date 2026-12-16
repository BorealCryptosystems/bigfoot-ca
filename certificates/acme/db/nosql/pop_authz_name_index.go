// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

type popNameIndexKey struct {
	Domain    string          `json:"domain"`
	AccountID string          `json:"accountID"`
	Type      acme.Identifier `json:"identifier"`
	Wildcard  bool            `json:"wildcard"`
}

func normalizedPoPName(identifier acme.Identifier, wildcard bool) (
	acme.Identifier, error,
) {
	switch identifier.Type {
	case acme.DNS:
		identifier.Value = strings.ToLower(identifier.Value)
		if wildcard {
			identifier.Value = strings.TrimPrefix(identifier.Value, "*.")
		}
		if identifier.Value == "" || strings.Contains(identifier.Value, "*") {
			return acme.Identifier{}, errors.New("invalid DNS authorization name")
		}
	case acme.IP:
		if wildcard {
			return acme.Identifier{}, errors.New("wildcard IP authorization is invalid")
		}
		address := net.ParseIP(identifier.Value)
		if address == nil {
			return acme.Identifier{}, errors.New("invalid IP authorization name")
		}
		identifier.Value = address.String()
	default:
		return acme.Identifier{}, errors.New("unsupported authorization identifier")
	}
	return identifier, nil
}

func popNameKey(accountID string, identifier acme.Identifier,
	wildcard bool,
) ([]byte, error) {
	if accountID == "" {
		return nil, errors.New("authorization account is empty")
	}
	normalized, err := normalizedPoPName(identifier, wildcard)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(popNameIndexKey{
		Domain: "bigfoot-pop-authz-name-v1", AccountID: accountID,
		Type: normalized, Wildcard: wildcard,
	})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encoded)
	return digest[:], nil
}

// addPoPNameIndexWrite adds an authorization lookup to the same transaction
// that makes an authorization valid. The caller holds authzIndexMu.
func (db *DB) addPoPNameIndexWrite(tx *database.Tx,
	authorization *dbAuthz,
) error {
	if authorization == nil || authorization.Status != acme.StatusValid ||
		(authorization.Identifier.Type != acme.DNS &&
			authorization.Identifier.Type != acme.IP) {
		return nil
	}
	key, err := popNameKey(authorization.AccountID,
		authorization.Identifier, authorization.Wildcard)
	if err != nil {
		return err
	}
	previousID, err := db.db.Get(popAuthzNameIndexTable, key)
	if err != nil && !nosql.IsErrNotFound(err) {
		return err
	}
	if err == nil && len(previousID) != 0 {
		previous, previousErr := db.getDBAuthz(context.Background(),
			string(previousID))
		if previousErr == nil && previous.AccountID == authorization.AccountID &&
			previous.Status == acme.StatusValid &&
			previous.ExpiresAt.After(authorization.ExpiresAt) {
			return nil
		}
	}
	tx.Set(popAuthzNameIndexTable, key, []byte(authorization.ID))
	return nil
}

// HasValidPoPNameAuthorization checks one indexed authorization without
// loading the account's full authorization table. Missing older indexes fail
// closed; the index never substitutes for checking the authorization record.
func (db *DB) HasValidPoPNameAuthorization(ctx context.Context,
	accountID string, identifier acme.Identifier, wildcard bool,
) (bool, error) {
	if ctx == nil || ctx.Err() != nil {
		return false, errors.New("authorization context is unavailable")
	}
	key, err := popNameKey(accountID, identifier, wildcard)
	if err != nil {
		return false, err
	}
	id, err := db.db.Get(popAuthzNameIndexTable, key)
	if nosql.IsErrNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(id) == 0 || len(id) > 128 {
		return false, errors.New("name authorization index is corrupt")
	}
	authorization, err := db.getDBAuthz(ctx, string(id))
	if err != nil {
		return false, err
	}
	expected, err := popNameKey(authorization.AccountID,
		authorization.Identifier, authorization.Wildcard)
	if err != nil || !bytes.Equal(expected, key) {
		return false, errors.New("name authorization index binding is corrupt")
	}
	return authorization.AccountID == accountID &&
		authorization.Status == acme.StatusValid &&
		time.Now().Before(authorization.ExpiresAt), nil
}
