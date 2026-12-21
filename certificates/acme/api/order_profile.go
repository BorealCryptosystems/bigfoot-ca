// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

// selectOrderProfile validates the explicit ACME profile before any order is
// stored. The MTC issuer and provisioner must be the same selected authority.
func selectOrderProfile(ctx context.Context, provisionerID string,
	raw json.RawMessage, payload []byte,
) (string, *acme.Error) {
	if len(raw) == 0 {
		return "", nil
	}
	fields, err := decodeUniqueJSONObject(payload)
	if err != nil {
		return "", acme.NewError(acme.ErrorInvalidProfileType,
			"ambiguous ACME profile request")
	}
	if _, present := fields["profile"]; !present || len(raw) > 64 {
		return "", acme.NewError(acme.ErrorInvalidProfileType,
			"invalid ACME profile request")
	}
	var profile string
	if err := json.Unmarshal(raw, &profile); err != nil ||
		profile != acme.MTCShortLivedProfile {
		return "", acme.NewError(acme.ErrorInvalidProfileType,
			"unsupported ACME profile")
	}
	issuer, present := acme.MTCOrderIssuerFromContext(ctx)
	if !present || issuer.ProvisionerID() != provisionerID {
		return "", acme.NewError(acme.ErrorInvalidProfileType,
			"ACME profile is unavailable for this provisioner")
	}
	return profile, nil
}
