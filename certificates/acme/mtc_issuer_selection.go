// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import "context"

// MTCOrderIssuerSelector resolves one journal without performing a PKI effect.
// A nil origin permits current-journal selection for a new operation only. A
// supplied origin must select that journal or fail. An empty supplied origin
// is accepted only by fixed single-journal issuers, never by a family.
// Returned issuers remain fixed even if the family subsequently rotates.
// Selection grants no account, provisioner or certificate authorization.
type MTCOrderIssuerSelector interface {
	SelectMTCIssuer(context.Context, *string) (MTCOrderIssuer, error)
}

// SelectMTCOrderIssuer checks the selected issuer's provisioner and origin.
// Call only after authorizing the associated order or certificate. A fixed
// issuer remains usable without implementing family selection.
func SelectMTCOrderIssuer(ctx context.Context, source MTCOrderIssuer, origin *string) (MTCOrderIssuer, error) {
	if ctx == nil || source == nil || source.ProvisionerID() == "" {
		return nil, NewErrorISE("MTC issuer selection is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	selected := source
	if family, ok := source.(MTCOrderIssuerSelector); ok {
		var err error
		selected, err = family.SelectMTCIssuer(ctx, origin)
		if err != nil {
			return nil, WrapErrorISE(err, "MTC journal selection failed")
		}
	}
	if selected == nil || selected.Origin() == "" ||
		selected.ProvisionerID() != source.ProvisionerID() ||
		origin != nil && *origin != "" && selected.Origin() != *origin {
		return nil, NewErrorISE("MTC selected issuer differs from its binding")
	}
	return selected, nil
}

// SelectMTCIssuer uses this already authorized order's durable origin. Once
// bound, even an empty legacy origin is supplied explicitly rather than
// treated as a new-operation request. Families refuse that legacy binding.
// SDK callers must authenticate the account before passing an order here.
func (o *Order) SelectMTCIssuer(ctx context.Context, source MTCOrderIssuer) (MTCOrderIssuer, error) {
	if o == nil || source == nil || o.ProvisionerID == "" ||
		source.ProvisionerID() != o.ProvisionerID {
		return nil, NewErrorISE("MTC issuer is unavailable for order")
	}
	var origin *string
	if o.MTC != nil {
		if !o.MTC.Valid() {
			return nil, NewErrorISE("MTC order journal binding is invalid")
		}
		value := o.MTC.Origin
		origin = &value
	}
	return SelectMTCOrderIssuer(ctx, source, origin)
}
