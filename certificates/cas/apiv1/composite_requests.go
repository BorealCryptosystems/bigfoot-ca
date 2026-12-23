package apiv1

import (
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// CompositeIssuerSigner signs with both components of one composite issuer key.
// The key implementation owns its component keys and does not expose them here.
type CompositeIssuerSigner interface {
	Profile() composite.Profile
	CreateCertificateFromIssuer(*x509.Certificate, *composite.Certificate, *composite.PublicKey, composite.DERLimits) ([]byte, error)
	CreateRevocationListFromIssuer(*x509.RevocationList, *composite.Certificate, composite.DERLimits) ([]byte, error)
}

// CreateCompositeCertificateRequest requires a composite issuer, a composite
// subject, or both. The subject key comes exclusively from the signed CSR.
type CreateCompositeCertificateRequest struct {
	// Limits bound DER for a conventional issuer. Composite and SLH issuers use their configured limits.
	Limits    composite.DERLimits
	Template  *x509.Certificate
	CSR       X509Request
	Lifetime  time.Duration
	Backdate  time.Duration
	RequestID string
}

// CreateCompositeCertificateResponse retains the exact signed DER.
type CreateCompositeCertificateResponse struct {
	Certificate      X509Certificate
	CertificateChain []X509Certificate
}

// RenewCompositeCertificateRequest carries a previously authorized old
// certificate. A nil NewCSR retains its subject key; a non-nil signed NewCSR
// selects the replacement key. The authority must authenticate and authorize
// the old certificate before calling this CAS operation.
type RenewCompositeCertificateRequest struct {
	// Limits apply as for CreateCompositeCertificateRequest. OldIssuerDER, when
	// set, must be the issuer already authenticated by the authority during rotation.
	Limits         composite.DERLimits
	OldIssuerDER   []byte
	Template       *x509.Certificate
	OldCertificate X509Certificate
	NewCSR         *X509Request
	Lifetime       time.Duration
	Backdate       time.Duration
	RequestID      string
}

type RenewCompositeCertificateResponse = CreateCompositeCertificateResponse

// CompositeCertificateAuthorityService is implemented only by CAS providers
// qualified to issue the selected composite profile.
type CompositeCertificateAuthorityService interface {
	CreateCompositeCertificate(*CreateCompositeCertificateRequest) (*CreateCompositeCertificateResponse, error)
	RenewCompositeCertificate(*RenewCompositeCertificateRequest) (*RenewCompositeCertificateResponse, error)
}

// CompositeCertificateAuthorityCRLGenerator signs a CRL with the configured
// composite issuer. It returns the same DER response as the classical CAS.
type CompositeCertificateAuthorityCRLGenerator interface {
	CreateCompositeCRL(*CreateCRLRequest) (*CreateCRLResponse, error)
}
