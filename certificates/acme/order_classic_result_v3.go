// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"context"
	"errors"

	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

// persistClassicSignedResult validates the exact leaf against the order
// before either CA or ACME storage can expose it. The durable result is
// recorded before the CA store; publication is a separate terminal CAS.
func persistClassicSignedResult(ctx context.Context, order *Order,
	auth interface {
		StoreClassicSQLCertificate(context.Context, certdb.ClassicSQLCACertificate) error
	},
	recovered ClassicSQLRecoveredResult,
	record func(context.Context) error,
	publish func(context.Context) (*Order, error),
) error {
	if err := ValidateClassicSQLRecoveredResult(recovered); err != nil {
		return err
	}
	if err := ValidateClassicSQLIssuedOrder(order, recovered); err != nil {
		return err
	}
	if err := record(ctx); err != nil {
		return err
	}
	if err := auth.StoreClassicSQLCertificate(ctx,
		certdb.ClassicSQLCACertificate{
			OrderID:             recovered.OrderID,
			AccountID:           recovered.AccountID,
			ProvisionerID:       recovered.ProvisionerID,
			CSRHash:             recovered.CSRHash,
			IssuerFingerprint:   recovered.IssuerFingerprint,
			Serial:              recovered.Serial,
			IntentDigest:        recovered.IntentDigest,
			ChainDER:            recovered.ChainDER,
			CertificateDataJSON: recovered.CertificateDataJSON,
		}); err != nil {
		return err
	}
	completed, err := publish(ctx)
	if errors.Is(err, ErrClassicFinalizationUncertain) {
		return WrapError(ErrorOrderNotReadyType, err,
			"signed result is retained but cannot be published")
	}
	if err != nil {
		return WrapErrorISE(err, "signed result publication failed")
	}
	*order = *completed
	return nil
}
