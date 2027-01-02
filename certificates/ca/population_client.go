// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/google/uuid"
)

// PopulationWithContext submits exactly one authenticated administration
// request. A preparation returns a fingerprint, never implicit approval.
// On uncertain transport outcomes inspect the plan before any further action.
func (c *AdminClient) PopulationWithContext(ctx context.Context, in authority.PopulationRequest) (*authority.PopulationView, error) {
	if err := adminRequestContext(ctx); err != nil {
		return nil, err
	}
	if in.Action == "" || strings.TrimSpace(in.Action) != in.Action {
		return nil, errors.New("invalid population action")
	}
	var out authority.PopulationView
	if err := c.issuerAdminCall(ctx, http.MethodPost, "issuer-populations", nil, in, &out); err != nil {
		return nil, err
	}
	if out.Action != in.Action || out.Authority == uuid.Nil || out.At.IsZero() ||
		out.Fingerprint != "" && !issuerAdminDigest(out.Fingerprint) ||
		strings.HasPrefix(in.Action, "plan.") && in.Fingerprint != "" && in.Fingerprint != out.Fingerprint {
		return nil, unknownIssuerAdminOutcome(errors.New("inconsistent certificate population response"))
	}
	return &out, nil
}
