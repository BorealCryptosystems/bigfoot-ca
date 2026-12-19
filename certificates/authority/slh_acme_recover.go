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
)

// SLHACMERecovery is the exact signed result of one already claimed ACME
// operation. Its caller checks the durable intent and order; the authority
// independently validates the path against its configured roots before any
// certificate store write. No method here can invoke a signer.
type SLHACMERecovery struct {
	Serial              string
	ProvisionerID       string
	ChainDER            [][]byte
	CertificateDataJSON []byte
	CompletedAt         time.Time
}

// ConfirmSLHACMEStored retains and reads back the exact SLH leaf and
// provisioner attribution. It refuses an external admin certificate store
// because its overwrite and read-back contract differs from the local/SQL
// authority store.
func (a *Authority) ConfirmSLHACMEStored(ctx context.Context,
	result SLHACMERecovery,
) error {
	if a == nil || a.mtcRole || ctx == nil || ctx.Err() != nil ||
		result.ProvisionerID == "" || result.CompletedAt.IsZero() {
		return errors.New("SLH ACME recovery is unavailable")
	}
	if _, external := a.adminDB.(interface {
		StoreCertificateChain(provisioner.Interface, ...*x509.Certificate) error
	}); external {
		return errors.New("SLH ACME recovery requires the authority store")
	}
	if _, external := a.adminDB.(interface {
		StoreCertificateChain(...*x509.Certificate) error
	}); external {
		return errors.New("SLH ACME recovery requires the authority store")
	}
	store, ok := a.db.(*db.DB)
	if !ok {
		return errors.New("SLH ACME authority store is unavailable")
	}
	if _, accepted := a.slhCycleIssuerProfile(); !accepted {
		return errors.New("SLH ACME issuer profile is unavailable")
	}
	_, slhIssuer := a.SLHX509Profile()
	if !verifyIssuedSLHPathDER(a, result.ChainDER,
		slhIssuer, result.CompletedAt) {
		return errors.New("SLH ACME signed chain is not trusted")
	}
	return store.EnsureExactSLHACMECertificate(ctx,
		db.ExactSLHACMECertificate{
			Serial:              result.Serial,
			ProvisionerID:       result.ProvisionerID,
			ChainDER:            result.ChainDER,
			CertificateDataJSON: result.CertificateDataJSON,
		})
}
