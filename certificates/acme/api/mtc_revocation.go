// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

type mtcRelativeRevocationReader interface {
	acme.MTCRevocationIssuer
	MatchesCompletedRelative(context.Context, [32]byte, []byte, []byte) (bool, error)
}

// The serial is only an index. Require both the ACME order binding and the
// exact alternate reconstructed by its issuer before using the stored leaf.
func verifyRelativeRevocation(ctx context.Context, db acme.DB,
	stored *acme.Certificate, supplied *x509.Certificate, provisionerID string,
) *acme.Error {
	invalid := acme.NewError(acme.ErrorMalformedType, "certificate does not match a completed MTC issuance")
	selected, ok := acme.MTCOrderIssuerFromContext(ctx)
	if !ok || selected.ProvisionerID() != provisionerID ||
		stored.OrderID == "" || stored.ID != "mtc-"+stored.OrderID ||
		!certificate.HasMTCProofAlgorithm(stored.Leaf.Raw) ||
		!certificate.HasMTCProofAlgorithm(supplied.Raw) ||
		!bytes.Equal(stored.Leaf.RawTBSCertificate, supplied.RawTBSCertificate) {
		return invalid
	}
	issuer, ok := selected.(mtcRelativeRevocationReader)
	if !ok {
		return acme.NewError(acme.ErrorNotImplementedType, "MTC alternate verification is unavailable")
	}
	order, err := db.GetOrder(ctx, stored.OrderID)
	if err != nil {
		return acme.WrapErrorISE(err, "error retrieving MTC revocation order")
	}
	if !order.MatchesMTCIssuance(issuer.Origin()) ||
		order.ID != stored.OrderID || order.AccountID != stored.AccountID ||
		order.ProvisionerID != provisionerID || order.CertificateID != stored.ID {
		return invalid
	}
	match, err := issuer.MatchesCompletedRelative(ctx, order.MTC.RequestID,
		stored.Leaf.Raw, supplied.Raw)
	if err != nil {
		return acme.WrapErrorISE(err, "error reading completed MTC issuance")
	}
	if !match {
		return invalid
	}
	return nil
}
