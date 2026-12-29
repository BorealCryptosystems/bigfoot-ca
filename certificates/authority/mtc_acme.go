// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

// ACMEMTCIssuer binds one authority to one MTC log for ACME finalization.
// The CA runtime must supervise the log and its checkpoint worker separately.
type ACMEMTCIssuer struct {
	authority      *Authority
	engine         *issuer.Issuer
	caDER          []byte
	provisionerID  string
	maxOutstanding int
	propertiesPEM  []byte
	landmarkRetry  time.Duration
}

// NewACMEMTCIssuerWithCRL also binds the exact trusted CA certificate used
// by the MTC direct CRL writer. The certificate must come from configuration,
// not an ACME request or its certificate chain.
func NewACMEMTCIssuerWithCRL(a *Authority, engine *issuer.Issuer,
	provisionerID string, maxOutstanding int, groupPatterns [][]byte,
	landmarkRetry time.Duration, caDER []byte,
) (*ACMEMTCIssuer, error) {
	result, err := NewACMEMTCIssuer(a, engine, provisionerID,
		maxOutstanding, groupPatterns, landmarkRetry)
	if err != nil {
		return nil, err
	}
	result.caDER = bytes.Clone(caDER)
	return result, nil
}

func (a *ACMEMTCIssuer) RevokeMTC(ctx context.Context,
	options *RevokeOptions,
) error {
	if a == nil || a.authority == nil || a.engine == nil {
		return errors.New("ACME MTC revocation issuer is unavailable")
	}
	return a.authority.RevokeMTC(ctx, options, a.engine, a.caDER)
}

func NewACMEMTCIssuer(a *Authority, engine *issuer.Issuer,
	provisionerID string, maxOutstanding int, groupPatterns [][]byte,
	landmarkRetry time.Duration,
) (*ACMEMTCIssuer, error) {
	if a == nil || !a.mtcRole || engine == nil || engine.Origin() == "" ||
		provisionerID == "" || maxOutstanding <= 0 ||
		landmarkRetry < time.Second {
		return nil, errors.New("ACME MTC authority or issuer is unavailable")
	}
	standaloneGroup, err := transport.StandaloneGroupPattern(engine.CAID())
	if err != nil {
		return nil, err
	}
	groups := append([][]byte{standaloneGroup}, groupPatterns...)
	properties, err := transport.CertificatePropertiesPEM(engine.CAID(), groups)
	if err != nil {
		return nil, err
	}
	return &ACMEMTCIssuer{authority: a, engine: engine,
		provisionerID: provisionerID, maxOutstanding: maxOutstanding,
		propertiesPEM: properties, landmarkRetry: landmarkRetry}, nil
}

func (a *ACMEMTCIssuer) CompleteLandmarkRelative(ctx context.Context,
	requestID [32]byte,
) ([]byte, []byte, error) {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return nil, nil, errors.New("ACME MTC landmark issuer is unavailable")
	}
	der, err := a.engine.StoredLandmarkRelative(ctx, requestID, time.Now())
	if err != nil {
		return nil, nil, err
	}
	number, err := a.engine.LandmarkNumberForRequest(requestID)
	if err != nil {
		return nil, nil, err
	}
	properties, err := transport.LandmarkPropertiesPEM(a.engine.CAID(),
		a.engine.LogNumber(), number)
	if err != nil {
		return nil, nil, err
	}
	return der, properties, nil
}

func (a *ACMEMTCIssuer) LandmarkRetryAfter() time.Duration {
	if a == nil {
		return 0
	}
	return a.landmarkRetry
}

// CertificatePropertiesPEM describes this issuer's exact MTC trust anchor and
// configured groups for ACME clients that request the properties media type.
func (a *ACMEMTCIssuer) CertificatePropertiesPEM() []byte {
	if a == nil {
		return nil
	}
	return append([]byte(nil), a.propertiesPEM...)
}

func (a *ACMEMTCIssuer) BindMTCOrder(ctx context.Context, orderID,
	accountID string, requestID, csrHash [32]byte,
) error {
	if a == nil || ctx == nil || ctx.Err() != nil ||
		requestID == [32]byte{} || csrHash == [32]byte{} {
		return errors.New("ACME MTC order binding is unavailable")
	}
	return a.engine.BindACMEOrder(ledger.ACMEOrderRef{
		Origin:    a.Origin(),
		RequestID: requestID, CSRHash: csrHash,
		OrderID: orderID, AccountID: accountID,
		ProvisionerID: a.provisionerID,
	}, a.maxOutstanding)
}

func (a *ACMEMTCIssuer) Origin() string {
	if a == nil {
		return ""
	}
	return a.engine.Origin()
}

func (a *ACMEMTCIssuer) ProvisionerID() string {
	if a == nil {
		return ""
	}
	return a.provisionerID
}

func (a *ACMEMTCIssuer) SubmitACMEMTCWithContext(ctx context.Context,
	requestID [32]byte, provisionerID string, csr *x509.CertificateRequest,
	options provisioner.SignOptions, extra ...provisioner.SignOption,
) (uint64, error) {
	if a == nil {
		return 0, errors.New("ACME MTC issuer is unavailable")
	}
	if provisionerID != a.provisionerID {
		return 0, errors.New("ACME MTC provisioner is not configured")
	}
	return a.authority.SubmitACMEMTCWithContext(ctx, a.engine, requestID,
		provisionerID, csr, options, extra...)
}
