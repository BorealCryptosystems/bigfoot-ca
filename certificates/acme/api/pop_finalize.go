// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// finalizePoP receives an order already bound to this account and provisioner.
// The decoded JWS payload is an object with no members (ACME PoP §6.1).
// A zero-length payload is POST-as-GET and cannot request issuance.
func finalizePoP(w http.ResponseWriter, r *http.Request, db acme.DB,
	order *acme.Order, prov acme.Provisioner, payload []byte,
) {
	ctx := r.Context()
	fields, err := decodeUniqueJSONObject(payload)
	if err != nil || len(fields) != 0 {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
			"PoP finalization requires an empty JSON object"))
		return
	}
	if order.Status != acme.StatusValid {
		ap, ok := prov.(*provisioner.ACME)
		if !ok || !ap.PoPEnabled() || !ap.AllowsPoPProfile(string(order.PoP.Profile)) {
			render.Error(w, r, acme.NewError(acme.ErrorPopKeyRejectedByPolicyType,
				"PoP is not allowed for this key"))
			return
		}
	}
	if err := validateFinalizationPolicies(ctx, db, prov, order); err != nil {
		render.Error(w, r, err)
		return
	}
	authority, ok := mustAuthority(ctx).(acme.KEMCertificateAuthority)
	if !ok {
		render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType,
			"ML-KEM certificate issuer is unavailable"))
		return
	}
	if err := order.FinalizePoP(ctx, db, authority, prov); err != nil {
		render.Error(w, r, err)
		return
	}
	linker := acme.MustLinkerFromContext(ctx)
	linker.LinkOrder(ctx, order)
	w.Header().Set("Location", linker.GetLink(ctx, acme.OrderLinkType,
		order.ID))
	render.JSON(w, r, order)
}
