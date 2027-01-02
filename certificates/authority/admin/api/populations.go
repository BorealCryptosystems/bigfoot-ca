// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// Read the same wire representation as the SDK. Reject duplicates,
// unknown fields and case aliases even in nested policy documents.
func issuerPopulations(m *authority.IssuerAdministration, r *http.Request) (any, error) {
	if r.Body == nil || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return nil, registry.ErrInvalid
	}
	var input authority.PopulationRequest
	reader := http.MaxBytesReader(nil, r.Body, authority.IssuerPlanImportLimit)
	if err := jsonv2.UnmarshalRead(reader, &input, json.FormatByteArrayAsArray(true), jsonv2.RejectUnknownMembers(true)); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, tooLarge
		}
		return nil, registry.ErrInvalid
	}
	view, err := m.Population(r.Context(), input)
	if errors.Is(err, decision.ErrInventoryPageSize) {
		return nil, &http.MaxBytesError{Limit: authority.IssuerPlanImportLimit}
	}
	if err != nil {
		return nil, err
	}
	if input.Action == "crypto.inventory" || input.Action == "crypto.impact" {
		// Rows are bounded while scanning. Include metadata and the encoder's
		// trailing newline before sending a response the SDK cannot consume.
		body, err := json.Marshal(view)
		if err != nil {
			return nil, err
		}
		if len(body)+1 > authority.IssuerPlanImportLimit {
			return nil, &http.MaxBytesError{Limit: authority.IssuerPlanImportLimit}
		}
		return json.RawMessage(body), nil
	}
	return view, nil
}
