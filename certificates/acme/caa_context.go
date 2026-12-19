// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// CAAChecker evaluates one DNS identifier against the configured issuer
// identities. It returns an error for both denials and indeterminate DNS.
type CAAChecker interface {
	Check(context.Context, string, []string) error
}

type caaCheckerKey struct{}

// This is the total DNS budget for one finalization, independent of the
// number of identifiers in its order. The DNS checker also bounds each name.
const maxOrderCAADuration = 10 * time.Second

// NewCAACheckerContext binds the CA's DNS resolver to ACME requests.
func NewCAACheckerContext(ctx context.Context, checker CAAChecker) context.Context {
	return context.WithValue(ctx, caaCheckerKey{}, checker)
}

// CAACheckerConfigured reports whether this CA has an explicit DNS checker.
// Admin provisioner mutations use it to reject an enabled CAA policy that
// cannot be enforced by the running CA.
func CAACheckerConfigured(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	checker, ok := ctx.Value(caaCheckerKey{}).(CAAChecker)
	return ok && checker != nil
}

func checkOrderCAA(ctx context.Context, identifiers []Identifier, p Provisioner) error {
	selected, ok := p.(*provisioner.ACME)
	if !ok || len(selected.CaaIdentities) == 0 {
		return nil
	}
	if ctx == nil {
		return NewError(ErrorCaaType, "CAA resolver is unavailable")
	}
	checker, ok := ctx.Value(caaCheckerKey{}).(CAAChecker)
	if !ok || checker == nil {
		return NewError(ErrorCaaType, "CAA resolver is unavailable")
	}
	lookupContext, cancel := context.WithTimeout(ctx, maxOrderCAADuration)
	defer cancel()
	for _, identifier := range identifiers {
		if identifier.Type != DNS {
			continue
		}
		if err := lookupContext.Err(); err != nil {
			return NewError(ErrorCaaType, "CAA lookup did not complete")
		}
		if err := checker.Check(lookupContext, identifier.Value, selected.CaaIdentities); err != nil {
			return NewError(ErrorCaaType, "CAA does not authorize DNS issuance")
		}
		if err := lookupContext.Err(); err != nil {
			return NewError(ErrorCaaType, "CAA does not authorize DNS issuance")
		}
	}
	return nil
}
