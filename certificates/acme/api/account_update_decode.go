// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const maxAccountUpdatePayloadBytes = 1 << 20

// decodeAccountUpdate distinguishes an omitted field from an explicit empty
// contact list and refuses ambiguous members before Go's case-insensitive
// struct decoder sees them. Unknown fields remain ignorable under RFC 8555.
func decodeAccountUpdate(data []byte) (UpdateAccountRequest, error) {
	var update UpdateAccountRequest
	if len(data) == 0 || len(data) > maxAccountUpdatePayloadBytes {
		return update, errors.New("ACME account update size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return update, errors.New("ACME account update must be an object")
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return update, errors.New("ACME account update field is malformed")
		}
		if _, duplicate := seen[key]; duplicate {
			return update, errors.New("ACME account update has duplicate fields")
		}
		seen[key] = struct{}{}
		for _, known := range []string{"contact", "status"} {
			if strings.EqualFold(key, known) && key != known {
				return update, errors.New("ACME account update field name is noncanonical")
			}
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return update, errors.New("ACME account update value is malformed")
		}
		if (key == "contact" || key == "status") &&
			bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return update, errors.New("ACME account update field cannot be null")
		}
		if key == "status" && bytes.Equal(bytes.TrimSpace(value), []byte(`""`)) {
			return update, errors.New("ACME account update status cannot be empty")
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return update, errors.New("ACME account update is malformed")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return update, errors.New("ACME account update has trailing data")
	}
	if err := json.Unmarshal(data, &update); err != nil {
		return update, errors.New("ACME account update is malformed")
	}
	return update, nil
}
