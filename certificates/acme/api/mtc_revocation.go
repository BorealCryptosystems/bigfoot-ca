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

// An authenticated revoker may be the issuing account, an account authorized
// for the names, or the certificate key. Preserve that authorization contract;
// separately bind the stored certificate to its issuing order and provisioner.
func selectMTCRevocationIssuer(ctx context.Context, db acme.DB,
	stored *acme.Certificate, provisionerID string,
) (acme.MTCOrderIssuer, *acme.Order, error) {
	invalid := acme.NewError(acme.ErrorMalformedType, "certificate does not match a completed MTC issuance")
	source, ok := acme.MTCOrderIssuerFromContext(ctx)
	if !ok || source.ProvisionerID() != provisionerID || stored == nil ||
		stored.Leaf == nil || stored.OrderID == "" || stored.ID != "mtc-"+stored.OrderID {
		return nil, nil, invalid
	}
	order, err := db.GetOrder(ctx, stored.OrderID)
	if err != nil {
		return nil, nil, acme.WrapErrorISE(err, "error retrieving MTC revocation order")
	}
	if order == nil || !order.MTC.Valid() || order.Status != acme.StatusValid ||
		order.ID != stored.OrderID || order.AccountID != stored.AccountID ||
		order.ProvisionerID != provisionerID || order.CertificateID != stored.ID {
		return nil, nil, invalid
	}
	selected, err := order.SelectMTCIssuer(ctx, source)
	if err != nil {
		return nil, nil, err
	}
	if order.MTC.Origin != "" && !order.MatchesMTCIssuance(selected.Origin()) {
		return nil, nil, invalid
	}
	return selected, order, nil
}

func sameMTCRevocationTBS(stored *acme.Certificate, supplied *x509.Certificate) bool {
	return stored != nil && stored.Leaf != nil && supplied != nil &&
		certificate.HasMTCProofAlgorithm(stored.Leaf.Raw) &&
		certificate.HasMTCProofAlgorithm(supplied.Raw) &&
		bytes.Equal(stored.Leaf.RawTBSCertificate, supplied.RawTBSCertificate)
}

// The serial is only an index. Require both the ACME order binding and the
// exact alternate reconstructed by its issuer before using the stored leaf.
func verifyRelativeRevocation(ctx context.Context, db acme.DB,
	stored *acme.Certificate, supplied *x509.Certificate, provisionerID string,
) *acme.Error {
	invalid := acme.NewError(acme.ErrorMalformedType, "certificate does not match a completed MTC issuance")
	if !sameMTCRevocationTBS(stored, supplied) {
		return invalid
	}
	selected, order, err := selectMTCRevocationIssuer(ctx, db, stored, provisionerID)
	if err != nil {
		return acme.WrapErrorISE(err, "MTC revocation journal is unavailable")
	}
	issuer, ok := selected.(mtcRelativeRevocationReader)
	if !ok {
		return acme.NewError(acme.ErrorNotImplementedType, "MTC alternate verification is unavailable")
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
