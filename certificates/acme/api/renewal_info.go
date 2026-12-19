// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
)

// RenewalInfoResponse is the public RFC 9773 response for one issued certificate.
type RenewalInfoResponse struct {
	SuggestedWindow struct {
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	} `json:"suggestedWindow"`
}

// GetRenewalInfo returns the stable renewal window of a certificate issued by
// the selected ACME provisioner. The resource is intentionally unauthenticated.
func GetRenewalInfo(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	identifier := chi.URLParam(r, "certID")
	_, serial, err := acme.ParseARIIdentifier(identifier)
	if err != nil {
		http.Error(w, "invalid renewal identifier", http.StatusBadRequest)
		return
	}

	prov, err := acmeProvisionerFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	db := acme.MustDatabaseFromContext(ctx)
	cert, err := db.GetCertificateBySerial(ctx, serial.String())
	if err != nil {
		var acmeErr *acme.Error
		if errors.As(err, &acmeErr) && acmeErr.Status == http.StatusBadRequest {
			http.NotFound(w, r)
			return
		}
		render.Error(w, r, acme.WrapErrorISE(err, "error retrieving renewal certificate"))
		return
	}
	if cert == nil || cert.Leaf == nil {
		http.NotFound(w, r)
		return
	}
	canonical, err := acme.ARIIdentifier(cert.Leaf)
	if err != nil || canonical != identifier {
		http.NotFound(w, r)
		return
	}
	order, err := db.GetOrder(ctx, cert.OrderID)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error retrieving renewal order"))
		return
	}
	if order == nil || order.ProvisionerID != prov.GetID() ||
		order.AccountID != cert.AccountID || order.CertificateID != cert.ID {
		http.NotFound(w, r)
		return
	}
	now, err := acme.DecisionNow(ctx, db)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err,
			"error reading ACME decision clock"))
		return
	}
	if !now.Before(cert.Leaf.NotAfter) {
		http.NotFound(w, r)
		return
	}
	start, end, err := acme.SuggestedRenewalWindow(cert.Leaf)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "invalid renewal window"))
		return
	}
	var response RenewalInfoResponse
	response.SuggestedWindow.Start = start
	response.SuggestedWindow.End = end
	w.Header().Set("Retry-After", "21600")
	render.JSON(w, r, &response)
}
