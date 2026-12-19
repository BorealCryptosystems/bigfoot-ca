package softcas

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"time"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
)

func init() {
	apiv1.Register(apiv1.SoftCAS, func(ctx context.Context, opts apiv1.Options) (apiv1.CertificateAuthorityService, error) {
		return New(ctx, opts)
	})
}

var now = time.Now

// SoftCAS implements a Certificate Authority Service using Golang or KMS
// crypto. This is the default CAS used in step-ca.
type SoftCAS struct {
	CertificateChain          []*x509.Certificate
	Signer                    crypto.Signer
	CertificateSigner         func() ([]*x509.Certificate, crypto.Signer, error)
	KeyManager                kms.KeyManager
	CompositeCertificateChain []apiv1.X509Certificate
	CompositeSigner           apiv1.CompositeIssuerSigner
	CompositeDERLimits        composite.DERLimits
	SLHCertificateChain       []apiv1.X509Certificate
	SLHSigner                 crypto.Signer
	SLHDERLimits              composite.DERLimits
}

// New creates a new CertificateAuthorityService implementation using Golang or KMS
// crypto.
func New(_ context.Context, opts apiv1.Options) (*SoftCAS, error) {
	compositeSelected := len(opts.CompositeCertificateChain) != 0 || opts.CompositeSigner != nil
	slhSelected := len(opts.SLHCertificateChain) != 0 || opts.SLHSigner != nil
	if !opts.IsCreator {
		switch {
		case slhSelected && (len(opts.SLHCertificateChain) == 0 || opts.SLHSigner == nil):
			return nil, errors.New("softCAS SLH issuer requires certificate chain and signer")
		case slhSelected && (compositeSelected || len(opts.CertificateChain) != 0 ||
			opts.Signer != nil || opts.CertificateSigner != nil):
			return nil, errors.New("softCAS cannot combine SLH and other issuers")
		case slhSelected:
			// The SLH signer and issuer are checked before every signature.
		case compositeSelected && (len(opts.CompositeCertificateChain) == 0 || opts.CompositeSigner == nil):
			return nil, errors.New("softCAS composite issuer requires certificate chain and signer")
		case compositeSelected && (len(opts.CertificateChain) != 0 || opts.Signer != nil || opts.CertificateSigner != nil):
			return nil, errors.New("softCAS cannot combine classical and composite issuers")
		case compositeSelected:
			// The composite issuer is checked before every signature below.
		case len(opts.CertificateChain) == 0 && opts.CertificateSigner == nil:
			return nil, errors.New("softCAS 'CertificateChain' cannot be nil")
		case opts.Signer == nil && opts.CertificateSigner == nil:
			return nil, errors.New("softCAS 'signer' cannot be nil")
		}
	}
	return &SoftCAS{
		CertificateChain:          opts.CertificateChain,
		Signer:                    opts.Signer,
		CertificateSigner:         opts.CertificateSigner,
		KeyManager:                opts.KeyManager,
		CompositeCertificateChain: append([]apiv1.X509Certificate(nil), opts.CompositeCertificateChain...),
		CompositeSigner:           opts.CompositeSigner,
		CompositeDERLimits:        opts.CompositeDERLimits,
		SLHCertificateChain:       append([]apiv1.X509Certificate(nil), opts.SLHCertificateChain...),
		SLHSigner:                 opts.SLHSigner,
		SLHDERLimits:              opts.SLHDERLimits,
	}, nil
}

// Type returns the type of this CertificateAuthorityService.
func (c *SoftCAS) Type() apiv1.Type {
	return apiv1.SoftCAS
}

// GetSigner implements [apiv1.CertificateAuthoritySigner] and returns a
// [crypto.Signer] with the intermediate key.
func (c *SoftCAS) GetSigner() (crypto.Signer, error) {
	_, signer, err := c.getCertSigner()
	return signer, err
}

// CreateCertificate signs a new certificate using Golang or KMS crypto.
func (c *SoftCAS) CreateCertificate(req *apiv1.CreateCertificateRequest) (*apiv1.CreateCertificateResponse, error) {
	switch {
	case req == nil:
		return nil, errors.New("createCertificateRequest cannot be nil")
	case req.Template == nil:
		return nil, errors.New("createCertificateRequest `template` cannot be nil")
	case req.Lifetime == 0:
		return nil, errors.New("createCertificateRequest `lifetime` cannot be 0")
	}
	if err := rejectReservedNativeSerial(req.Template); err != nil {
		return nil, err
	}

	t := now()

	// Provisioners can also set specific values.
	if req.Template.NotBefore.IsZero() {
		req.Template.NotBefore = t.Add(-1 * req.Backdate)
	}
	if req.Template.NotAfter.IsZero() {
		req.Template.NotAfter = t.Add(req.Lifetime)
	}

	chain, signer, err := c.getCertSigner()
	if err != nil {
		return nil, err
	}
	req.Template.Issuer = chain[0].Subject

	cert, err := createCertificate(req.Template, chain[0], req.Template.PublicKey, signer)
	if err != nil {
		return nil, err
	}

	return &apiv1.CreateCertificateResponse{
		Certificate:      cert,
		CertificateChain: chain,
	}, nil
}

// RenewCertificate signs the given certificate template using Golang or KMS crypto.
func (c *SoftCAS) RenewCertificate(req *apiv1.RenewCertificateRequest) (*apiv1.RenewCertificateResponse, error) {
	switch {
	case req == nil:
		return nil, errors.New("renewCertificateRequest cannot be nil")
	case req.Template == nil:
		return nil, errors.New("createCertificateRequest `template` cannot be nil")
	case req.Lifetime == 0:
		return nil, errors.New("createCertificateRequest `lifetime` cannot be 0")
	}
	if err := rejectReservedNativeSerial(req.Template); err != nil {
		return nil, err
	}

	t := now()
	req.Template.NotBefore = t.Add(-1 * req.Backdate)
	req.Template.NotAfter = t.Add(req.Lifetime)

	chain, signer, err := c.getCertSigner()
	if err != nil {
		return nil, err
	}
	req.Template.Issuer = chain[0].Subject

	cert, err := createCertificate(req.Template, chain[0], req.Template.PublicKey, signer)
	if err != nil {
		return nil, err
	}

	return &apiv1.RenewCertificateResponse{
		Certificate:      cert,
		CertificateChain: chain,
	}, nil
}

// RevokeCertificate revokes the given certificate in step-ca. In SoftCAS this
// operation is a no-op as the actual revoke will happen when we store the entry
// in the db.
func (c *SoftCAS) RevokeCertificate(req *apiv1.RevokeCertificateRequest) (*apiv1.RevokeCertificateResponse, error) {
	if len(c.SLHCertificateChain) != 0 {
		if req == nil || c.requireSLHIssuer() != nil {
			return nil, errors.New("SLH revocation issuer is not configured")
		}
		return &apiv1.RevokeCertificateResponse{Certificate: req.Certificate}, nil
	}
	if len(c.CompositeCertificateChain) != 0 {
		if req == nil || c.CompositeSigner == nil || len(c.CertificateChain) != 0 ||
			c.Signer != nil || c.CertificateSigner != nil {
			return nil, errors.New("composite revocation issuer is not configured")
		}
		return &apiv1.RevokeCertificateResponse{Certificate: req.Certificate}, nil
	}
	chain, _, err := c.getCertSigner()
	if err != nil {
		return nil, err
	}
	return &apiv1.RevokeCertificateResponse{
		Certificate:      req.Certificate,
		CertificateChain: chain,
	}, nil
}

// CreateCRL will create a new CRL based on the RevocationList passed to it
func (c *SoftCAS) CreateCRL(req *apiv1.CreateCRLRequest) (*apiv1.CreateCRLResponse, error) {
	certChain, signer, err := c.getCertSigner()
	if err != nil {
		return nil, err
	}
	revocationListBytes, err := x509.CreateRevocationList(rand.Reader, req.RevocationList, certChain[0], signer)
	if err != nil {
		return nil, err
	}

	return &apiv1.CreateCRLResponse{CRL: revocationListBytes}, nil
}

// CreateCertificateAuthority creates a root or an intermediate certificate.
func (c *SoftCAS) CreateCertificateAuthority(req *apiv1.CreateCertificateAuthorityRequest) (response *apiv1.CreateCertificateAuthorityResponse, err error) {
	switch {
	case req == nil:
		return nil, errors.New("createCertificateAuthorityRequest cannot be nil")
	case req.Template == nil:
		return nil, errors.New("createCertificateAuthorityRequest `template` cannot be nil")
	case req.Lifetime == 0:
		return nil, errors.New("createCertificateAuthorityRequest `lifetime` cannot be 0")
	case req.Type == apiv1.IntermediateCA && req.Parent == nil:
		return nil, errors.New("createCertificateAuthorityRequest `parent` cannot be nil")
	case req.Type == apiv1.IntermediateCA && req.Parent.Certificate == nil:
		return nil, errors.New("createCertificateAuthorityRequest `parent.template` cannot be nil")
	case req.Type == apiv1.IntermediateCA && req.Parent.Signer == nil:
		return nil, errors.New("createCertificateAuthorityRequest `parent.signer` cannot be nil")
	}
	if err := rejectReservedNativeSerial(req.Template); err != nil {
		return nil, err
	}

	key, err := c.createKey(req.CreateKey)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && key != nil &&
			key.CreateSignerRequest.SignatureProfile != "" &&
			strings.HasPrefix(key.Name, "pkcs11:") {
			err = errors.Wrap(err, "CA creation failed after PKCS #11 key generation; token key may remain")
		}
	}()

	signer, err := c.createSigner(&key.CreateSignerRequest)
	if err != nil {
		return nil, err
	}

	t := now()
	if req.Template.NotBefore.IsZero() {
		req.Template.NotBefore = t.Add(-1 * req.Backdate)
	}
	if req.Template.NotAfter.IsZero() {
		req.Template.NotAfter = t.Add(req.Lifetime)
	}

	var cert *x509.Certificate
	switch req.Type {
	case apiv1.RootCA:
		cert, err = createCertificate(req.Template, req.Template, signer.Public(), signer)
		if err != nil {
			return nil, err
		}
	case apiv1.IntermediateCA:
		cert, err = createCertificate(req.Template, req.Parent.Certificate, signer.Public(), req.Parent.Signer)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.Errorf("createCertificateAuthorityRequest `type=%d' is invalid or not supported", req.Type)
	}

	// Add the parent
	var chain []*x509.Certificate
	if req.Parent != nil {
		chain = append(chain, req.Parent.Certificate)
		chain = append(chain, req.Parent.CertificateChain...)
	}

	return &apiv1.CreateCertificateAuthorityResponse{
		Name:             cert.Subject.CommonName,
		Certificate:      cert,
		CertificateChain: chain,
		KeyName:          key.Name,
		PublicKey:        key.PublicKey,
		PrivateKey:       key.PrivateKey,
		Signer:           signer,
	}, nil
}

// initializeKeyManager initializes the default key manager if was not given.
func (c *SoftCAS) initializeKeyManager() (err error) {
	if c.KeyManager == nil {
		c.KeyManager, err = kms.New(context.Background(), kmsapi.Options{
			Type: kmsapi.DefaultKMS,
		})
	}
	return
}

// getCertSigner returns the certificate chain and signer to use.
func (c *SoftCAS) getCertSigner() ([]*x509.Certificate, crypto.Signer, error) {
	if c.SLHSigner != nil || len(c.SLHCertificateChain) != 0 {
		return nil, nil, errors.New("classical signing is unavailable for an SLH issuer")
	}
	if c.CompositeSigner != nil || len(c.CompositeCertificateChain) != 0 {
		return nil, nil, errors.New("classical signing is unavailable for a composite issuer")
	}
	if c.CertificateSigner != nil {
		return c.CertificateSigner()
	}
	return c.CertificateChain, c.Signer, nil
}

// createKey uses the configured kms to create a key.
func (c *SoftCAS) createKey(req *kmsapi.CreateKeyRequest) (*kmsapi.CreateKeyResponse, error) {
	if err := c.initializeKeyManager(); err != nil {
		return nil, err
	}
	if req == nil {
		req = &kmsapi.CreateKeyRequest{
			SignatureAlgorithm: kmsapi.ECDSAWithSHA256,
		}
	}
	return c.KeyManager.CreateKey(req)
}

// createSigner uses the configured kms to create a singer
func (c *SoftCAS) createSigner(req *kmsapi.CreateSignerRequest) (crypto.Signer, error) {
	if err := c.initializeKeyManager(); err != nil {
		return nil, err
	}
	return c.KeyManager.CreateSigner(req)
}

// createCertificate sets the SignatureAlgorithm of the template if necessary
// and calls x509util.CreateCertificate.
func createCertificate(template, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	if err := rejectReservedNativeSerial(template); err != nil {
		return nil, err
	}
	// Signers can specify the signature algorithm. This is especially important
	// when x509.CreateCertificate attempts to validate a RSAPSS signature.
	if template.SignatureAlgorithm == 0 {
		if sa, ok := signer.(apiv1.SignatureAlgorithmGetter); ok {
			template.SignatureAlgorithm = sa.SignatureAlgorithm()
		} else if _, ok := parent.PublicKey.(*rsa.PublicKey); ok {
			// For RSA issuers, only overwrite the default algorithm is the
			// intermediate is signed with an RSA signature scheme.
			if isRSA(parent.SignatureAlgorithm) {
				template.SignatureAlgorithm = parent.SignatureAlgorithm
			}
		}
	}
	return x509util.CreateCertificate(template, parent, pub, signer)
}

func isRSA(sa x509.SignatureAlgorithm) bool {
	switch sa {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA:
		return true
	case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return true
	default:
		return false
	}
}
