// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
)

const accountOrderPageSize = 16
const maxAccountOrderCursorQueryBytes = 700
const maxAccountOrderStorageKeyBytes = 255

var errAccountOrderCursor = errors.New("invalid account orders cursor")

// accountOrderCursor decodes a single canonical, account-bound query value.
// The storage key remains opaque to the caller but includes its account prefix.
func accountOrderCursor(r *http.Request, accountID string) ([]byte, error) {
	if r == nil || r.URL == nil || len(accountID) == 0 || len(accountID) > 255 {
		return nil, errAccountOrderCursor
	}
	query := r.URL.RawQuery
	if query == "" && !r.URL.ForceQuery {
		return nil, nil
	}
	if len(query) > maxAccountOrderCursorQueryBytes ||
		!strings.HasPrefix(query, "cursor=") {
		return nil, errAccountOrderCursor
	}
	token := strings.TrimPrefix(query, "cursor=")
	if token == "" || strings.ContainsAny(token, "&;=+%") {
		return nil, errAccountOrderCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != token ||
		len(decoded) < 3 || decoded[0] != 1 {
		return nil, errAccountOrderCursor
	}
	accountLength := int(decoded[1])
	if accountLength != len(accountID) ||
		len(decoded) < 2+accountLength+1 ||
		!bytes.Equal(decoded[2:2+accountLength], []byte(accountID)) {
		return nil, errAccountOrderCursor
	}
	key := decoded[2+accountLength:]
	if len(key) > maxAccountOrderStorageKeyBytes ||
		len(key) < 1+accountLength+8+1 ||
		key[0] != byte(accountLength) ||
		!bytes.Equal(key[1:1+accountLength], []byte(accountID)) {
		return nil, errAccountOrderCursor
	}
	return append([]byte(nil), key...), nil
}

func encodeAccountOrderCursor(accountID string, key []byte) (string, error) {
	if len(accountID) == 0 || len(accountID) > 255 ||
		len(key) < 1+len(accountID)+8+1 ||
		len(key) > maxAccountOrderStorageKeyBytes ||
		key[0] != byte(len(accountID)) ||
		!bytes.Equal(key[1:1+len(accountID)], []byte(accountID)) {
		return "", errAccountOrderCursor
	}
	payload := make([]byte, 0, 2+len(accountID)+len(key))
	payload = append(payload, 1, byte(len(accountID)))
	payload = append(payload, accountID...)
	payload = append(payload, key...)
	token := base64.RawURLEncoding.EncodeToString(payload)
	if len("cursor=")+len(token) > maxAccountOrderCursorQueryBytes {
		return "", errAccountOrderCursor
	}
	return token, nil
}
