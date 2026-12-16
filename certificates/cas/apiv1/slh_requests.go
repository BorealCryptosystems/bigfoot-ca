// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"crypto/x509"
	"time"
)

// CreateSLHCertificateRequest carries a verified SLH or classical CSR and an
// authorized Step-CA certificate template. An SLH issuer can sign either an
// SLH or classical subject key; a classical issuer can sign an SLH subject
// key. SoftCAS takes the subject key from the signed CSR, never from an
// untrusted template field.
type CreateSLHCertificateRequest struct {
	Template  *x509.Certificate
	CSR       X509Request
	Lifetime  time.Duration
	Backdate  time.Duration
	RequestID string
}

// CreateSLHCertificateResponse retains the exact signed DER and issuer chain.
type CreateSLHCertificateResponse struct {
	Certificate      X509Certificate
	CertificateChain []X509Certificate
}

// RenewSLHCertificateRequest carries an already authenticated and authorized
// old certificate. NewCSR changes its subject key to an SLH or classical
// key; nil retains the old key. OldIssuerDER is optional: the authority sets
// it only after validating a historical issuer path against current roots.
// A CAS still verifies the old certificate signature with this issuer; an
// absent value retains the current-issuer check for older callers.
type RenewSLHCertificateRequest struct {
	Template       *x509.Certificate
	OldCertificate X509Certificate
	OldIssuerDER   []byte
	NewCSR         *X509Request
	Lifetime       time.Duration
	Backdate       time.Duration
	RequestID      string
}

type RenewSLHCertificateResponse = CreateSLHCertificateResponse

// SLHCertificateAuthorityService is an opt-in CAS contract for an SLH
// subject key or issuer signature. The existing classical and composite
// service contracts remain unchanged.
type SLHCertificateAuthorityService interface {
	CreateSLHCertificate(*CreateSLHCertificateRequest) (*CreateSLHCertificateResponse, error)
	RenewSLHCertificate(*RenewSLHCertificateRequest) (*RenewSLHCertificateResponse, error)
}

// SLHCertificateAuthorityCRLGenerator signs a CRL with the selected issuer.
type SLHCertificateAuthorityCRLGenerator interface {
	CreateSLHCRL(*CreateCRLRequest) (*CreateCRLResponse, error)
}
