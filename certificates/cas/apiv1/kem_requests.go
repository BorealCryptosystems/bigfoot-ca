// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// CreateKEMCertificateRequest carries the exact ML-KEM subject key from an
// authorized ACME PoP order and the CA-approved certificate template. It is
// not a CSR. Only the ACME PoP issuance path may construct this request.
type CreateKEMCertificateRequest struct {
	// Decision, when present, pins the issuer and serial reserved by ACME.
	Decision    *KEMIssuanceDecision
	Template    *x509.Certificate
	Subject     *mlkem.PublicKey
	Lifetime    time.Duration
	Backdate    time.Duration
	Limits      composite.DERLimits
	RequestID   string
	Provisioner *ProvisionerInfo
}

// CreateKEMCertificateResponse retains the exact leaf and issuer DER.
type CreateKEMCertificateResponse struct {
	Certificate      X509Certificate
	CertificateChain []X509Certificate
}

// KEMCertificateAuthorityService is an opt-in CAS contract for a proved
// ML-KEM subject. A CAS without this capability cannot issue such a leaf.
type KEMCertificateAuthorityService interface {
	CreateKEMCertificate(*CreateKEMCertificateRequest) (*CreateKEMCertificateResponse, error)
}
