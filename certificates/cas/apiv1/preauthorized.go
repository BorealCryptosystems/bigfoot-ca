// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

// PreauthorizedSignClaim binds the exact CSR, issuer and serial to one durable
// signing start. Begin must commit the caller's one-use claim before the
// private key is invoked. The CAS validates all three bindings first.
type PreauthorizedSignClaim struct {
	CSRHash           [32]byte
	IssuerFingerprint [32]byte
	Serial            string
	Begin             func() error
	// CheckSize may impose a tighter bound on the classical result before Begin.
	CheckSize func(leafDERBytes, chainDERBytes int) error
}

// PreparedPreauthorizedIssuer retains one issuer chain and signer snapshot.
// An issuer rotation after preparation cannot silently change the certificate
// whose fingerprint was committed by the caller. Its methods never persist a
// certificate; the authority must register and store the exact result.
type PreparedPreauthorizedIssuer interface {
	IssuerFingerprint() [32]byte
	CreateCertificate(*CreateCertificateRequest,
		PreauthorizedSignClaim) (*CreateCertificateResponse, error)
	CreateCompositeCertificate(*CreateCompositeCertificateRequest,
		PreauthorizedSignClaim) (*CreateCompositeCertificateResponse, error)
}

// PreauthorizedCertificateAuthorityService is an optional local CAS capability.
// A CAS without this interface cannot serve durable preauthorized finalization.
type PreauthorizedCertificateAuthorityService interface {
	PreparePreauthorizedIssuer() (PreparedPreauthorizedIssuer, error)
}
