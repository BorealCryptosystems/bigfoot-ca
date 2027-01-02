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
// With Action "crypto.inventory", Inventory lists the selected certificates.
// With "crypto.impact", Exposure contains only affected or uncertain rows.
// Both are privileged, single-page reads. Continue with the same request
// and the returned Cursor. Summary.Rows counts impact rows in either view.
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
	if in.Action == "crypto.inventory" || in.Action == "crypto.impact" {
		if err := checkCertificatePage(in, &out); err != nil {
			return nil, err
		}
	}
	return &out, nil
}

// Reject a cross-action reply or a silently missing page. An incomplete
// exact selection deliberately returns only diagnostics and no totals.
func checkCertificatePage(in authority.PopulationRequest, out *authority.PopulationView) error {
	invalid := errors.New("inconsistent certificate inventory page")
	if out.Summary == nil {
		if out.Selection != nil && (len(out.Selection.Unknown) > 0 || len(out.Selection.InvalidLines) > 0) &&
			len(out.Inventory) == 0 && len(out.Exposure) == 0 && out.Cursor == "" {
			return nil
		}
		return invalid
	}
	s := out.Summary
	items, other, total := out.Inventory, len(out.Exposure), s.Total
	if in.Action == "crypto.impact" {
		items, other, total = out.Exposure, len(out.Inventory), s.Rows
	}
	n := len(items)
	limit := in.Limit
	if limit == 0 {
		limit = 100
	}
	if other != 0 || !s.At.Equal(out.At) || s.Rows < 0 || s.Rows > s.Total || n > limit || n > total {
		return invalid
	}
	if in.Cursor == "" {
		if n != min(limit, total) || (out.Cursor != "") != (total > limit) {
			return invalid
		}
	} else if n == 0 || n > total-limit || out.Cursor != "" && (n != limit || out.Cursor == in.Cursor || total <= limit+n) {
		return invalid
	}
	seen := make(map[string]bool, n)
	for _, item := range items {
		if !issuerAdminDigest(item.Thumbprint) || seen[item.Thumbprint] || item.Serial == "" || item.Algorithm == "" || item.SANs == nil {
			return invalid
		}
		seen[item.Thumbprint] = true
	}
	return nil
}
