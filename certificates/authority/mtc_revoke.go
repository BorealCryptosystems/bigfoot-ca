// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
)

// RevokeMTC applies the ordinary revocation policy to a certificate completed
// by this MTC log. If CRLs are regenerated on revoke, it uses the MTC writer
// for the same CRL slot rather than the classical writer. The caller must
// authenticate and authorize the revocation before calling this method.
func (a *Authority) RevokeMTC(ctx context.Context, options *RevokeOptions,
	engine *issuer.Issuer, caDER []byte,
) error {
	if a == nil || !a.mtcRole || a.db == nil || a.config == nil || ctx == nil ||
		ctx.Err() != nil || options == nil || options.Crt == nil ||
		options.Crt.SerialNumber == nil || engine == nil || engine.Origin() == "" ||
		options.Serial != options.Crt.SerialNumber.String() ||
		options.Crt.SerialNumber.Sign() <= 0 ||
		options.Crt.SerialNumber.BitLen() > 64 ||
		!certificate.HasMTCProofAlgorithm(options.Crt.Raw) {
		return errors.New("MTC revocation requires a completed certificate and issuer")
	}
	if store, ok := a.db.(*db.DB); ok && store.SQLSchemaValidationOnly() {
		if err := store.MTCSQLContinuityHealth(); err != nil {
			return err
		}
	}
	completed, err := engine.MatchesCompletedCertificate(
		options.Crt.SerialNumber.Uint64(), options.Crt.Raw)
	if err != nil {
		return err
	}
	if !completed {
		return errors.New("MTC certificate was not completed by this issuer")
	}
	registered, err := a.db.GetCertificate(options.Serial)
	if err != nil || registered == nil ||
		!bytes.Equal(registered.Raw, options.Crt.Raw) {
		return errors.New("MTC certificate does not match the authority record")
	}
	if a.config.CRL.IsEnabled() && a.config.CRL.GenerateOnRevoke {
		if len(caDER) == 0 {
			return errors.New("MTC CRL issuer certificate is required")
		}
		if err := engine.ValidateCRLIssuer(caDER); err != nil {
			return err
		}
	}
	return a.revokeWithCRL(ctx, options, func() error {
		return a.GenerateMTCCRL(ctx, engine, caDER, time.Now().UTC())
	})
}
