// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"errors"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
)

// CheckReplacement verifies a canonical predecessor against current storage.
// allowOverlap must also have been granted at order creation. This read is
// not a reservation and does not grant any certificate operation.
func CheckReplacement(ctx context.Context, db DB, accountID string,
	prov Provisioner, requested []Identifier, identifier string, allowOverlap bool,
) (*Certificate, decision.Link, error) {
	_, serial, err := ParseARIIdentifier(identifier)
	if err != nil {
		return nil, 0, NewError(ErrorMalformedType, "invalid replaces identifier")
	}
	cert, err := db.GetCertificateBySerial(ctx, serial.String())
	if err != nil {
		var acmeErr *Error
		if errors.As(err, &acmeErr) && acmeErr.Status == http.StatusBadRequest {
			return nil, 0, NewError(ErrorMalformedType, "replacement certificate unavailable")
		}
		return nil, 0, WrapErrorISE(err, "error retrieving replacement certificate")
	}
	if cert == nil || cert.ID == "" || cert.Leaf == nil || accountID == "" || prov == nil || prov.GetID() == "" || cert.AccountID != accountID || cert.OrderID == "" {
		return nil, 0, NewError(ErrorMalformedType, "replacement certificate unavailable")
	}
	canonical, err := ARIIdentifier(cert.Leaf)
	if err != nil || canonical != identifier {
		return nil, 0, NewError(ErrorMalformedType, "replacement certificate unavailable")
	}
	prior, err := db.GetOrder(ctx, cert.OrderID)
	if err != nil {
		return nil, 0, WrapErrorISE(err, "error retrieving replacement order")
	}
	if prior == nil || prior.ID != cert.OrderID || prior.AccountID != accountID ||
		prior.ProvisionerID != prov.GetID() || prior.CertificateID != cert.ID ||
		prior.Status != StatusValid {
		return nil, 0, NewError(ErrorMalformedType, "replacement certificate unavailable")
	}
	link, ok := ReplacementLink(prior, cert.Leaf, requested, allowOverlap && ReplacementOverlapAllowed(prov))
	if !ok {
		return nil, 0, NewError(ErrorMalformedType, "replacement certificate unavailable")
	}
	return cert, link, nil
}
