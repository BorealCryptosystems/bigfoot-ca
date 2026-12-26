// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import "encoding/json"

// ToLog augments the existing request log, without changing the ACME response.
// Processing an issuer-bound order requires a verified original result; neither
// its absence nor expiry authorizes another signature. The operator marker is
// derived from the durable state, so it survives a restart without a log cache.
// Publication failures retain their private cause in the existing error log.
func (o *Order) ToLog() (any, error) {
	var state string
	if o != nil && o.Assignment != nil {
		switch o.Status {
		case StatusProcessing:
			state = "awaiting-verified-result"
		case StatusInvalid:
			// Invalidity alone proves neither a signed result nor a refusal
			// to publish one. The issuance journal owns those facts.
			state = "order-invalid"
		}
	}
	view := struct {
		*Order
		Finalization string `json:"issuerFinalization,omitempty"`
	}{Order: o, Finalization: state}
	b, err := json.Marshal(view)
	if err != nil {
		return nil, WrapErrorISE(err, "error marshaling order for logging")
	}
	return string(b), nil
}
