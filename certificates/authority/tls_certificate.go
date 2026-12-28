package authority

import (
	"crypto"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/pkg/errors"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// GetTLSCertificate creates a new leaf certificate to be used by the CA HTTPS server.
func (a *Authority) GetTLSCertificate() (*tls.Certificate, error) {
	fatal := func(err error) (*tls.Certificate, error) {
		return nil, errs.Wrap(http.StatusInternalServerError, err, "authority.GetTLSCertificate")
	}

	profile := ""
	if a.config.AuthorityConfig != nil {
		profile = a.config.AuthorityConfig.X509Profile
	}
	if a.config.ServiceTLS != nil || capability.IsComposite(profile) || capability.IsSLH(profile) || a.RequiresSeparateServiceTLS() {
		if a.config.ServiceTLS == nil {
			return fatal(errors.New("missing service TLS identity"))
		}
		identity, err := loadServiceTLSCertificate(a.config.ServiceTLS, a.password)
		if err != nil {
			return fatal(err)
		}
		root, err := LoadServiceTLSRoot(a.config.ServiceTLS.Root)
		if err != nil {
			return fatal(err)
		}
		if err := VerifyServiceTLSIdentity(identity, root, a.config.DNSNames); err != nil {
			return fatal(err)
		}
		if err := a.protectService(identity.Leaf.RawSubjectPublicKeyInfo, false); err != nil {
			return fatal(err)
		}
		return identity, nil
	}
	if err := a.config.ValidateX509Profile(); err != nil {
		return fatal(err)
	}
	// The server identity follows the explicitly selected CA profile.
	var priv crypto.PrivateKey
	var err error
	if profile == "" || profile == "classic" {
		priv, err = keyutil.GenerateDefaultKey()
	} else {
		priv, err = keyutil.GenerateKey(profile, "", 0)
	}
	if err != nil {
		return fatal(err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return fatal(errors.New("private key is not a crypto.Signer"))
	}

	// prepare the sans: IPv6 DNS hostname representations are converted to their IP representation
	sans := make([]string, len(a.config.DNSNames))
	for i, san := range a.config.DNSNames {
		if strings.HasPrefix(san, "[") && strings.HasSuffix(san, "]") {
			if ip := net.ParseIP(san[1 : len(san)-1]); ip != nil {
				san = ip.String()
			}
		}
		sans[i] = san
	}

	// Create initial certificate request.
	cr, err := x509util.CreateCertificateRequest(a.config.CommonName, sans, signer)
	if err != nil {
		return fatal(err)
	}
	if err := validateCSRProfile(profile, cr); err != nil {
		return fatal(err)
	}

	// Generate certificate template directly from the certificate request.
	template, err := x509util.NewCertificate(cr)
	if err != nil {
		return fatal(err)
	}

	// Get x509 certificate template, set validity and sign it.
	now := time.Now()
	certTpl := template.GetCertificate()
	certTpl.NotBefore = now.Add(-1 * time.Minute)
	certTpl.NotAfter = now.Add(24 * time.Hour)
	fixedExpiry := a.config.MTC != nil && a.config.MTC.ServiceTLSUntilIssuerExpiry
	if fixedExpiry {
		certTpl.NotAfter, err = a.serviceTLSIssuerExpiry(now)
		if err != nil {
			return fatal(err)
		}
	}

	// Policy and constraints require this fields to be set. At this moment they
	// are only present in the extra extension.
	certTpl.DNSNames = cr.DNSNames
	certTpl.IPAddresses = cr.IPAddresses
	certTpl.EmailAddresses = cr.EmailAddresses
	certTpl.URIs = cr.URIs

	// Fail if name constraints do not allow the server names.
	if err := a.constraintsEngine.ValidateCertificate(certTpl); err != nil {
		return fatal(err)
	}

	// StepCAS chooses its own lifetime. A local issuer uses the template term.
	var lifetime time.Duration
	if casapi.TypeOf(a.x509CAService) != casapi.StepCAS {
		lifetime = certTpl.NotAfter.Sub(now)
	}

	if err := a.protectService(cr.RawSubjectPublicKeyInfo, true); err != nil {
		return fatal(err)
	}
	resp, err := a.x509CAService.CreateCertificate(&casapi.CreateCertificateRequest{
		Template:       certTpl,
		CSR:            cr,
		Lifetime:       lifetime,
		Backdate:       1 * time.Minute,
		IsCAServerCert: true,
	})
	if err != nil {
		return fatal(err)
	}
	if err := a.validateTLSCertificateProfile(profile, resp, signer); err != nil {
		return fatal(err)
	}

	if fixedExpiry && !resp.Certificate.NotAfter.Equal(a.GetIntermediateCertificate().NotAfter) {
		return fatal(errors.New("unexpected HTTPS certificate expiration"))
	}

	// Generate PEM blocks to create tls.Certificate
	pemBlocks := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: resp.Certificate.Raw,
	})
	for _, crt := range resp.CertificateChain {
		pemBlocks = append(pemBlocks, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: crt.Raw,
		})...)
	}
	keyPEM, err := pemutil.Serialize(priv)
	if err != nil {
		return fatal(err)
	}

	tlsCrt, err := tls.X509KeyPair(pemBlocks, pem.EncodeToMemory(keyPEM))
	if err != nil {
		return fatal(err)
	}
	// Set leaf certificate
	tlsCrt.Leaf = resp.Certificate
	if err := a.verifyGeneratedService(&tlsCrt, sans); err != nil {
		return fatal(err)
	}
	return &tlsCrt, nil
}
