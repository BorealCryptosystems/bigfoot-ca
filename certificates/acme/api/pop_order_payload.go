// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// validatePoPOrderPayload rejects ambiguous or unknown fields only for the
// experimental PoP contract. Existing ACME order parsing remains unchanged.
func validatePoPOrderPayload(payload []byte) error {
	fields, err := decodeUniqueJSONObject(payload)
	if err != nil {
		return err
	}
	for name := range fields {
		switch name {
		case "identifiers", "notBefore", "notAfter", "popKey", "replaces":
		default:
			return errors.New("unknown PoP order field")
		}
	}
	if _, ok := fields["popKey"]; !ok {
		return errors.New("PoP order has no popKey")
	}
	if raw, ok := fields["replaces"]; ok {
		var identifier string
		if err := json.Unmarshal(raw, &identifier); err != nil ||
			identifier == "" {
			return errors.New("PoP replacement identifier is malformed")
		}
		if _, _, err := acme.ParseARIIdentifier(identifier); err != nil {
			return errors.New("PoP replacement identifier is malformed")
		}
	}
	var identifiers []json.RawMessage
	if err := json.Unmarshal(fields["identifiers"], &identifiers); err != nil ||
		len(identifiers) < 2 {
		return errors.New("PoP order identifiers are malformed")
	}
	for _, raw := range identifiers {
		identifier, err := decodeUniqueJSONObject(raw)
		if err != nil || len(identifier) != 2 {
			return errors.New("PoP identifier is malformed")
		}
		if _, ok := identifier["type"]; !ok {
			return errors.New("PoP identifier type is missing")
		}
		if _, ok := identifier["value"]; !ok {
			return errors.New("PoP identifier value is missing")
		}
	}
	return nil
}
