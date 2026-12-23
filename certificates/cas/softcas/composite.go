package softcas

import (
	"bytes"
	"crypto/x509"
	"time"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// CreateCompositeCRL signs the existing Step-CA CRL template using the
// composite issuer and retains its DER for the existing CRL database.
func (c *SoftCAS) CreateCompositeCRL(req *apiv1.CreateCRLRequest) (*apiv1.CreateCRLResponse, error) {
	if c == nil || req == nil || req.RevocationList == nil ||
		c.CompositeSigner == nil || len(c.CompositeCertificateChain) == 0 ||
		len(c.CertificateChain) != 0 || c.Signer != nil || c.CertificateSigner != nil ||
		len(c.SLHCertificateChain) != 0 || c.SLHSigner != nil {
		return nil, errors.New("composite CRL issuer is not configured")
	}
	issuer, err := c.CompositeCertificateChain[0].CompositeIssuer()
	if err != nil || issuer.SubjectPublicKey().Profile() != c.CompositeSigner.Profile() {
		return nil, errors.New("composite CRL issuer profile is invalid")
	}
	der, err := c.CompositeSigner.CreateRevocationListFromIssuer(
		req.RevocationList, issuer, c.CompositeDERLimits,
	)
	if err != nil {
		return nil, errors.Wrap(err, "sign composite CRL")
	}
	list, err := composite.ParseRevocationList(der, c.CompositeDERLimits)
	if err != nil || list.VerifySignature(issuer.SubjectPublicKey()) != nil {
		return nil, errors.New("composite CRL signature is invalid")
	}
	return &apiv1.CreateCRLResponse{CRL: der}, nil
}

// CreateCompositeCertificate signs an authorized template for a composite
// issuer, subject, or both. The signed CSR supplies the subject key.
func (c *SoftCAS) CreateCompositeCertificate(req *apiv1.CreateCompositeCertificateRequest) (*apiv1.CreateCompositeCertificateResponse, error) {
	if c == nil || req == nil || req.Template == nil || req.Lifetime <= 0 {
		return nil, errors.New("invalid composite certificate request")
	}
	if err := rejectReservedNativeSerial(req.Template); err != nil {
		return nil, err
	}
	request, err := req.CSR.Composite()
	if err != nil || c.CompositeSigner == nil {
		issuer, prepareErr := c.prepareSigningIssuer()
		if prepareErr != nil {
			return nil, prepareErr
		}
		return issuer.createMixed(req, nil)
	}
	return c.signCompositeCertificate(req.Template, request.SubjectPublicKey(), request.Profile(), req.Lifetime, req.Backdate)
}

// RenewCompositeCertificate only handles signing. The authority must first
// prove possession of, authorize, and check revocation of OldCertificate.
func (c *SoftCAS) RenewCompositeCertificate(req *apiv1.RenewCompositeCertificateRequest) (*apiv1.RenewCompositeCertificateResponse, error) {
	if c == nil || req == nil || req.Template == nil || req.Lifetime <= 0 {
		return nil, errors.New("invalid composite renewal request")
	}
	if err := rejectReservedNativeSerial(req.Template); err != nil {
		return nil, err
	}
	old, err := req.OldCertificate.Composite()
	if err != nil || c.CompositeSigner == nil {
		return c.renewMixed(req)
	}
	if len(c.CompositeCertificateChain) == 0 {
		return nil, errors.New("composite issuer is not configured")
	}
	issuer, err := c.CompositeCertificateChain[0].CompositeIssuer()
	if len(req.OldIssuerDER) != 0 {
		issuer, err = composite.ParseCompositeIssuer(req.OldIssuerDER, c.CompositeDERLimits)
	}
	if err != nil || old.Profile() != issuer.SubjectPublicKey().Profile() ||
		!bytes.Equal(old.IssuerDER(), issuer.SubjectDER()) ||
		old.VerifySignature(issuer.SubjectPublicKey()) != nil {
		return nil, errors.New("old composite certificate does not match issuer")
	}
	subject := old.SubjectPublicKey()
	if req.NewCSR != nil {
		request, err := req.NewCSR.Composite()
		if err != nil || !request.SubjectPublicKey().Replaces(subject) {
			return nil, errors.New("invalid composite rekey CSR")
		}
		subject = request.SubjectPublicKey()
	}
	return c.signCompositeCertificate(req.Template, subject, subject.Profile(), req.Lifetime, req.Backdate)
}

func (c *SoftCAS) signCompositeCertificate(templateInput *x509.Certificate, subject *composite.PublicKey, profile composite.Profile, lifetime, backdate time.Duration) (*apiv1.CreateCompositeCertificateResponse, error) {
	if err := rejectReservedNativeSerial(templateInput); err != nil {
		return nil, err
	}
	if c.CompositeSigner == nil || len(c.CompositeCertificateChain) == 0 {
		return nil, errors.New("composite issuer is not configured")
	}
	if len(c.CertificateChain) != 0 || c.Signer != nil || c.CertificateSigner != nil ||
		len(c.SLHCertificateChain) != 0 || c.SLHSigner != nil {
		return nil, errors.New("classical and composite issuers cannot be combined")
	}
	issuer, err := c.CompositeCertificateChain[0].CompositeIssuer()
	if err != nil || issuer.SubjectPublicKey().Profile() != c.CompositeSigner.Profile() || subject == nil {
		return nil, errors.New("composite issuer or subject is invalid")
	}
	if subject.Profile() != profile {
		return nil, errors.New("composite subject key profile differs")
	}
	template := *templateInput
	t := now()
	if template.NotBefore.IsZero() {
		template.NotBefore = t.Add(-backdate)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = t.Add(lifetime)
	}
	der, err := c.CompositeSigner.CreateCertificateFromIssuer(
		&template, issuer, subject, c.CompositeDERLimits,
	)
	if err != nil {
		return nil, errors.Wrap(err, "sign composite certificate")
	}
	certificate, err := apiv1.ParseCompositeCertificate(der, issuer.SubjectPublicKey().Profile(), c.CompositeDERLimits)
	if err != nil {
		return nil, errors.Wrap(err, "parse signed composite certificate")
	}
	parsed, err := certificate.Composite()
	if err != nil || parsed.SubjectPublicKey().Profile() != profile ||
		!bytes.Equal(parsed.SubjectPublicKey().Bytes(), subject.Bytes()) ||
		parsed.VerifySignature(issuer.SubjectPublicKey()) != nil {
		return nil, errors.New("composite certificate signature invalid")
	}
	return &apiv1.CreateCompositeCertificateResponse{
		Certificate:      certificate,
		CertificateChain: append([]apiv1.X509Certificate(nil), c.CompositeCertificateChain...),
	}, nil
}
