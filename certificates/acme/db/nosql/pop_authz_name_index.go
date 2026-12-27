// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/smallstep/nosql/database"
)

type popNameIndexKey struct {
	Domain    string          `json:"domain"`
	AccountID string          `json:"accountID"`
	Type      acme.Identifier `json:"identifier"`
	Wildcard  bool            `json:"wildcard"`
}

const popNameIndexIDBytes = 128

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

func popNamePrefix(accountID string, identifier acme.Identifier,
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
		Domain: "bigfoot-pop-authz-name-v3", AccountID: accountID,
		Type: normalized, Wildcard: wildcard,
	})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encoded)
	return digest[:], nil
}

// A key begins with the digest of account and normalized name. Inverting the
// sortable signed Unix seconds and nanoseconds puts the latest expiry first.
// The ID is included to make each authorization independently removable.
func popNameAuthorizationKey(authorization *dbAuthz) ([]byte, error) {
	if authorization == nil || authorization.ID == "" ||
		len(authorization.ID) > popNameIndexIDBytes || authorization.ExpiresAt.IsZero() {
		return nil, errors.New("name authorization identity or expiry is invalid")
	}
	prefix, err := popNamePrefix(authorization.AccountID,
		authorization.Identifier, authorization.Wildcard)
	if err != nil {
		return nil, err
	}
	key := make([]byte, 0, len(prefix)+12+1+popNameIndexIDBytes)
	key = append(key, prefix...)
	var ordered [12]byte
	seconds := uint64(authorization.ExpiresAt.Unix()) ^ (uint64(1) << 63)
	binary.BigEndian.PutUint64(ordered[:8], ^seconds)
	binary.BigEndian.PutUint32(ordered[8:],
		^uint32(authorization.ExpiresAt.Nanosecond()))
	key = append(key, ordered[:]...)
	key = append(key, byte(len(authorization.ID)))
	paddedID := make([]byte, popNameIndexIDBytes)
	copy(paddedID, authorization.ID)
	key = append(key, paddedID...)
	return key, nil
}

// addPoPNameIndexWrite adds one lookup in the transaction that makes an
// authorization valid. The caller holds authzIndexMu.
func (db *DB) addPoPNameIndexWrite(tx *database.Tx,
	authorization *dbAuthz,
) error {
	if authorization == nil || authorization.Status != acme.StatusValid ||
		(authorization.Identifier.Type != acme.DNS &&
			authorization.Identifier.Type != acme.IP) {
		return nil
	}
	key, err := popNameAuthorizationKey(authorization)
	if err != nil {
		return err
	}
	tx.Cmp(popAuthzNameIndexTable, key, nil)
	tx.Set(popAuthzNameIndexTable, key, []byte(authorization.ID))
	return nil
}

func (db *DB) removePoPNameIndexWrite(tx *database.Tx,
	authorization *dbAuthz,
) error {
	if authorization == nil || authorization.Status != acme.StatusValid ||
		(authorization.Identifier.Type != acme.DNS &&
			authorization.Identifier.Type != acme.IP) {
		return nil
	}
	key, err := popNameAuthorizationKey(authorization)
	if err != nil {
		return err
	}
	tx.Cmp(popAuthzNameIndexTable, key, []byte(authorization.ID))
	tx.Del(popAuthzNameIndexTable, key)
	return nil
}

// HasValidPoPNameAuthorization reads only the first ordered row for the name
// and checks the authorization itself before granting the revocation path.
func (db *DB) HasValidPoPNameAuthorization(ctx context.Context,
	accountID string, identifier acme.Identifier, wildcard bool,
) (bool, error) {
	if ctx == nil {
		return false, errors.New("authorization context is required")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if db == nil || db.db == nil {
		return false, errors.New("authorization store is unavailable")
	}
	prefix, err := popNamePrefix(accountID, identifier, wildcard)
	if err != nil {
		return false, err
	}
	pager, ok := db.db.(database.ContextPager)
	if !ok {
		return false, fmt.Errorf("bounded name authorization paging is unavailable: %w", database.ErrOpNotSupported)
	}
	// Badger orders its encoded keys by key length before their contents.
	// The exclusive lower bound must have the same length as every index key.
	lowerBound := make([]byte, len(prefix)+12+1+popNameIndexIDBytes)
	copy(lowerBound, prefix)
	page, err := pager.ListPageContext(ctx, popAuthzNameIndexTable, lowerBound, 1, 128)
	if err != nil {
		return false, err
	}
	if len(page) > 1 {
		return false, errors.New("name authorization page exceeds limit")
	}
	if len(page) == 0 {
		return false, nil
	}
	entry := page[0]
	if entry == nil || len(entry.Key) == 0 {
		return false, errors.New("name authorization index is corrupt")
	}
	if !bytes.HasPrefix(entry.Key, prefix) {
		return false, nil
	}
	if len(entry.Key) != len(prefix)+12+1+popNameIndexIDBytes ||
		len(entry.Value) == 0 || len(entry.Value) > popNameIndexIDBytes ||
		int(entry.Key[len(prefix)+12]) != len(entry.Value) ||
		!bytes.Equal(entry.Key[len(prefix)+13:len(prefix)+13+len(entry.Value)],
			entry.Value) {
		return false, errors.New("name authorization index is corrupt")
	}
	authorization, err := db.getPoPDBAuthz(ctx, string(entry.Value))
	if err != nil {
		return false, err
	}
	expected, err := popNameAuthorizationKey(authorization)
	if err != nil || !bytes.Equal(expected, entry.Key) ||
		authorization.AccountID != accountID ||
		authorization.Status != acme.StatusValid {
		return false, errors.New("name authorization index binding is corrupt")
	}
	now, err := db.orderNow(ctx)
	if err != nil {
		return false, err
	}
	return now.Before(authorization.ExpiresAt), nil
}

// HasValidNameAuthorization uses the same bounded index for ordinary ACME
// authorizations. The index is written for every valid DNS or IP
// authorization on supported stores, independently of the order profile.
func (db *DB) HasValidNameAuthorization(ctx context.Context,
	accountID string, identifier acme.Identifier, wildcard bool,
) (bool, error) {
	if db == nil || !db.popSupported {
		return false, errors.New("bounded name authorization index is unavailable")
	}
	return db.HasValidPoPNameAuthorization(ctx, accountID, identifier,
		wildcard)
}
