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

// ErrMTCRevocationPersisted indicates that AuthDB accepted the revocation
// before the immediate CRL publication failed. The periodic writer still
// owns recovery and the caller must not submit another revocation.
var ErrMTCRevocationPersisted = errors.New("MTC revocation recorded but CRL publication failed")

// MatchesCompletedRelative checks the alternate against this authority's
// durable issuance. SQL-backed logs use their shared clock and effect ledger.
func (a *ACMEMTCIssuer) MatchesCompletedRelative(ctx context.Context,
	requestID [32]byte, standalone, relative []byte,
) (bool, error) {
	if a == nil || a.authority == nil || !a.authority.mtcRole || a.engine == nil || ctx == nil || ctx.Err() != nil {
		return false, errors.New("ACME MTC revocation issuer is unavailable")
	}
	now := time.Now().UTC()
	if store, ok := a.authority.db.(*db.DB); ok && store.SQLSchemaValidationOnly() {
		if err := store.MTCSQLContinuityHealth(); err != nil {
			return false, err
		}
		var err error
		now, err = store.ServerNow(ctx)
		if err != nil || now.IsZero() {
			return false, errors.New("MTC SQL revocation clock is unavailable")
		}
	}
	return a.engine.MatchesCompletedRelative(ctx, requestID, standalone, relative, now)
}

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
		if err := a.GenerateMTCCRL(ctx, engine, caDER, time.Now().UTC()); err != nil {
			return errors.Join(ErrMTCRevocationPersisted, err)
		}
		return nil
	})
}
