// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/effect"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
)

// RegisterVerifiedHistoricalMTC registers an exact certificate whose local
// DER and SQL completion result already exist. It cannot claim a new effect
// or invoke a signer. The original provisioner must still be available so
// the authority can preserve its attribution when storing the certificate.
func (a *Authority) RegisterVerifiedHistoricalMTC(ctx context.Context,
	engine *issuer.Issuer, requestID [32]byte,
	provisionerID string, now time.Time,
) ([]byte, effect.Claim, bool, error) {
	if a == nil || a.db == nil || engine == nil || ctx == nil ||
		ctx.Err() != nil || requestID == [32]byte{} ||
		provisionerID == "" || now.IsZero() {
		return nil, effect.Claim{}, false,
			errors.New("historical MTC registration is unavailable")
	}
	der, claim, found, err := engine.VerifiedHistoricalACMECertificate(ctx,
		requestID, now)
	if err != nil || !found {
		return nil, effect.Claim{}, found, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert == nil || cert.SerialNumber == nil {
		return nil, effect.Claim{}, false,
			errors.New("historical MTC certificate is malformed")
	}
	provider, err := a.LoadProvisionerByCertificate(cert)
	if err != nil || provider == nil ||
		provider.GetType() != provisioner.TypeACME ||
		provider.GetID() != provisionerID {
		return nil, effect.Claim{}, false,
			errors.New("historical MTC certificate provisioner is unavailable")
	}
	store, ok := a.db.(*db.DB)
	if !ok || store == nil {
		return nil, effect.Claim{}, false, db.ErrNotImplemented
	}
	if err := store.EnsureExactMTCCertificate(ctx, provider, cert); err != nil {
		return nil, effect.Claim{}, false, err
	}
	return der, claim, true, nil
}
