// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
)

// finalizeMarkedPoP handles only the explicit experimental PoP marker.
// A classic malformed CSR retains the existing parser and error mapping.
func finalizeMarkedPoP(w http.ResponseWriter, r *http.Request,
	db acme.DB, account *acme.Account, prov acme.Provisioner,
	payload []byte,
) bool {
	if _, ok := db.(acme.PoPOrderStore); !ok {
		return false
	}
	fields, err := decodeUniqueJSONObject(payload)
	if err != nil || len(fields) != 1 {
		return false
	}
	var selected bool
	if err := json.Unmarshal(fields["pop"], &selected); err != nil || !selected {
		return false
	}
	ctx := r.Context()
	order, err := loadOwnedOrder(ctx, db,
		chi.URLParam(r, "ordID"), account, prov)
	if err != nil {
		render.Error(w, r, err)
		return true
	}
	if order.PoP == nil {
		return false
	}
	if err := validateFinalizationPolicies(ctx, db, prov, order); err != nil {
		render.Error(w, r, err)
		return true
	}
	authority, ok := mustAuthority(ctx).(acme.KEMCertificateAuthority)
	if !ok {
		render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType,
			"ML-KEM certificate issuer is unavailable"))
		return true
	}
	if err := order.FinalizePoP(ctx, db, authority, prov); err != nil {
		render.Error(w, r, err)
		return true
	}
	linker := acme.MustLinkerFromContext(ctx)
	linker.LinkOrder(ctx, order)
	w.Header().Set("Location", linker.GetLink(ctx, acme.OrderLinkType,
		order.ID))
	render.JSON(w, r, order)
	return true
}
