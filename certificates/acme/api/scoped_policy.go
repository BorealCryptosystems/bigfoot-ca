// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// An order can outlive the policies under which it was created. Re-read the
// binding for this request and check every name before any issuer dispatch.
// A previously completed order can still return its existing certificate.
func validateFinalizationPolicies(ctx context.Context, db acme.DB, prov acme.Provisioner, order *acme.Order) error {
	if order.Status == acme.StatusValid {
		return nil
	}
	if order.Replaces != "" {
		if prov == nil || order.ProvisionerID != prov.GetID() {
			return acme.NewError(acme.ErrorUnauthorizedType, "replacement provisioner differs")
		}
		if _, _, err := acme.CheckReplacement(ctx, db, order.AccountID, prov, order.Identifiers,
			order.Replaces, order.ReplacementOverlap); err != nil {
			return err
		}
	}
	ap, ok := prov.(*provisioner.ACME)
	if !ok {
		// Only the built-in ACME provisioner exposes scoped policies.
		return nil
	}
	var key *acme.ExternalAccountKey
	if ap.RequireEAB {
		var err error
		key, err = db.GetExternalAccountKeyByAccountID(ctx, ap.GetID(), order.AccountID)
		if err != nil && !acme.IsErrNotFound(err) {
			return acme.WrapErrorISE(err, "error retrieving external account binding key")
		}
		if err != nil || key == nil || key.ProvisionerID != ap.GetID() || key.AccountID != order.AccountID {
			return acme.NewError(acme.ErrorUnauthorizedType, "account has no verified external account binding")
		}
	}
	engine, err := newACMEPolicyEngine(key)
	if err != nil {
		return acme.WrapErrorISE(err, "error creating ACME policy engine")
	}
	for _, id := range order.Identifiers {
		if id.Type == acme.PoP {
			continue
		}
		if err := isIdentifierAllowed(engine, id); err != nil {
			return acme.WrapError(acme.ErrorRejectedIdentifierType, err, "not authorized")
		}
		if err := ap.AuthorizeOrderIdentifier(ctx, provisioner.ACMEIdentifier{
			Type:  provisioner.ACMEIdentifierType(id.Type),
			Value: id.Value,
		}); err != nil {
			return acme.WrapError(acme.ErrorRejectedIdentifierType, err, "not authorized")
		}
	}
	return nil
}
