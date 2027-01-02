// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// DecodeNewOrderRequest distinguishes PoP enrollment from a CSR order
// without interpreting absent, null or ambiguous method selectors as a
// request for fallback. It checks the wire shape before protocol validation.
func DecodeNewOrderRequest(payload []byte) (*NewOrderRequest, error) {
	if err := checkNewOrderMembers(payload); err != nil {
		return nil, err
	}
	var order NewOrderRequest
	if err := json.Unmarshal(payload, &order); err != nil {
		return nil, acme.WrapError(acme.ErrorMalformedType, err, "failed to unmarshal new-order request payload")
	}
	if order.PopKey != "" {
		if err := validatePoPOrderPayload(payload); err != nil {
			return nil, acme.WrapError(acme.ErrorMalformedType, err, "invalid PoP order payload")
		}
	}
	return &order, nil
}

func unsupportedEnrollmentField(name string) bool {
	return strings.EqualFold(name, "issuerGeneration") || strings.EqualFold(name, "population") || strings.EqualFold(name, "assignment") ||
		strings.EqualFold(name, "pop") || strings.EqualFold(name, "kemEnrollment") || strings.EqualFold(name, "kemMethod")
}

// A marker alongside a valid CSR must never silently become a CSR issuance.
func parseCSRFinalizePayload(payload []byte, dst *FinalizeRequest) error {
	fields, err := decodeUniqueJSONObject(payload)
	if err != nil {
		return errors.New("invalid finalize object")
	}
	for name := range fields {
		if unsupportedEnrollmentField(name) || strings.EqualFold(name, "popKey") || strings.EqualFold(name, "csr") && name != "csr" {
			return errors.New("invalid CSR finalize field")
		}
	}
	return json.Unmarshal(payload, dst)
}

// Reject ambiguous or null popKey members before decoding into a string.
// Otherwise an empty or duplicated key could become an ordinary CSR order.
func checkNewOrderMembers(payload []byte) error {
	fields, err := decodeUniqueJSONObject(payload)
	if err != nil {
		return acme.NewError(acme.ErrorMalformedType, "invalid newOrder object")
	}
	for name, raw := range fields {
		if unsupportedEnrollmentField(name) {
			return acme.NewError(acme.ErrorMalformedType, "unsupported enrollment field")
		}
		if !strings.EqualFold(name, "popKey") {
			continue
		}
		if name != "popKey" {
			return acme.NewError(acme.ErrorMalformedType, "invalid popKey member")
		}
		if len(raw) < 3 || raw[0] != '"' {
			return acme.NewError(acme.ErrorBadPopKeyType, "invalid popKey value")
		}
	}
	return nil
}

// validatePoPOrderPayload rejects ambiguous or unknown fields only for the
// experimental PoP contract. Existing ACME order parsing remains unchanged.
func validatePoPOrderPayload(payload []byte) error {
	fields, err := decodeUniqueJSONObject(payload)
	if err != nil {
		return err
	}
	for name := range fields {
		switch name {
		case "notBefore", "notAfter":
			if raw := fields[name]; len(raw) < 3 || raw[0] != '"' {
				return errors.New("invalid PoP order time")
			}
		case "identifiers", "popKey", "replaces":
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
		if value, ok := identifier["value"]; !ok || len(value) == 0 || value[0] != '"' {
			return errors.New("PoP identifier value is missing")
		}
	}
	return nil
}
