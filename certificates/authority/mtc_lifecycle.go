// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

// CheckMTCExistingCertificateForLifecycle is the common old-certificate gate
// for future renew and rekey operations. It verifies the standalone proof,
// chain and revocation policy, then applies the ordinary Step-CA provisioner
// renewal policy and AuthDB revocation state. The caller must independently
// verify possession of the old key and any new CSR; this is not an endpoint.
func (a *Authority) CheckMTCExistingCertificateForLifecycle(ctx context.Context,
	oldDER []byte, trust certificate.Trust,
) (*x509.Certificate, provisioner.Interface, error) {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return nil, nil, errs.BadRequest("invalid MTC lifecycle request")
	}
	old, err := certificate.VerifyStandaloneForLifecycle(oldDER, trust)
	if err != nil {
		return nil, nil, errs.UnauthorizedErr(err)
	}
	if _, err := a.LoadProvisionerByCertificate(old); err != nil {
		return nil, nil, errs.UnauthorizedErr(err)
	}
	provider, err := a.authorizeRenew(ctx, old)
	if err != nil {
		return nil, nil, err
	}
	return old, provider, nil
}
