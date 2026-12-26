package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"net/http"
	"strings"

	"github.com/pkg/errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

type tokenKey struct{}

// NewTokenContext adds the given token to the context.
func NewTokenContext(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, tokenKey{}, token)
}

// TokenFromContext returns the token from the given context.
func TokenFromContext(ctx context.Context) (token string, ok bool) {
	token, ok = ctx.Value(tokenKey{}).(string)
	return
}

// GetTLSOptions returns the tls options configured.
func (a *Authority) GetTLSOptions() *config.TLSOptions {
	return a.config.TLS
}

var (
	oidAuthorityKeyIdentifier            = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidSubjectKeyIdentifier              = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidExtensionIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
)

func withDefaultASN1DN(def *config.ASN1DN) provisioner.CertificateModifierFunc {
	return func(crt *x509.Certificate, _ provisioner.SignOptions) error {
		if def == nil {
			return errors.New("default ASN1DN template cannot be nil")
		}
		if len(crt.Subject.Country) == 0 && def.Country != "" {
			crt.Subject.Country = append(crt.Subject.Country, def.Country)
		}
		if len(crt.Subject.Organization) == 0 && def.Organization != "" {
			crt.Subject.Organization = append(crt.Subject.Organization, def.Organization)
		}
		if len(crt.Subject.OrganizationalUnit) == 0 && def.OrganizationalUnit != "" {
			crt.Subject.OrganizationalUnit = append(crt.Subject.OrganizationalUnit, def.OrganizationalUnit)
		}
		if len(crt.Subject.Locality) == 0 && def.Locality != "" {
			crt.Subject.Locality = append(crt.Subject.Locality, def.Locality)
		}
		if len(crt.Subject.Province) == 0 && def.Province != "" {
			crt.Subject.Province = append(crt.Subject.Province, def.Province)
		}
		if len(crt.Subject.StreetAddress) == 0 && def.StreetAddress != "" {
			crt.Subject.StreetAddress = append(crt.Subject.StreetAddress, def.StreetAddress)
		}
		if crt.Subject.SerialNumber == "" && def.SerialNumber != "" {
			crt.Subject.SerialNumber = def.SerialNumber
		}
		if crt.Subject.CommonName == "" && def.CommonName != "" {
			crt.Subject.CommonName = def.CommonName
		}
		return nil
	}
}

// GetX509Signer returns a [crypto.Signer] implementation using the intermediate
// key. With managed issuers it returns ErrRevisionRequired because
// direct signer access would bypass the authorization and receipt guard.
//
// This method can return a [NotImplementedError] if the CA is configured with a
// Certificate Authority Service (CAS) that does not implement the
// CertificateAuthoritySigner interface.
//
// [NotImplementedError]: https://pkg.go.dev/github.com/smallstep/certificates/cas/apiv1#NotImplementedError
func (a *Authority) GetX509Signer() (crypto.Signer, error) {
	if a.UsesIssuerRuntime() {
		return nil, ErrRevisionRequired
	}
	if s, ok := a.x509CAService.(casapi.CertificateAuthoritySigner); ok {
		return s.GetSigner()
	}
	return nil, casapi.NotImplementedError{}
}

// Sign creates a signed certificate from a certificate signing request. It
// creates a new context.Context, and calls into SignWithContext.
//
// Deprecated: Use authority.SignWithContext with an actual context.Context.
func (a *Authority) Sign(csr *x509.CertificateRequest, signOpts provisioner.SignOptions, extraOpts ...provisioner.SignOption) ([]*x509.Certificate, error) {
	return a.SignWithContext(context.Background(), csr, signOpts, extraOpts...)
}

// SignWithContext creates a signed certificate from a certificate signing
// request, taking the provided context.Context.
func (a *Authority) SignWithContext(ctx context.Context, csr *x509.CertificateRequest, signOpts provisioner.SignOptions, extraOpts ...provisioner.SignOption) ([]*x509.Certificate, error) {
	if a.UsesIssuerRuntime() {
		return a.signIndirect(ctx, csr, signOpts, extraOpts)
	}
	if a.mtcRole {
		return nil, errs.Forbidden("classical signing is unavailable in an MTC authority")
	}
	chain, prov, err := a.signX509(ctx, csr, signOpts, extraOpts...)
	a.meter.X509Signed(chain, prov, err)
	return chain, err
}

func (a *Authority) signX509(ctx context.Context, csr *x509.CertificateRequest, signOpts provisioner.SignOptions, extraOpts ...provisioner.SignOption) ([]*x509.Certificate, provisioner.Interface, error) {
	return a.signX509WithIssuer(ctx, csr, signOpts, nil, extraOpts...)
}

// signX509WithIssuer shares the existing CSR, provisioner, template, policy,
// constraints, and webhook checks with an alternative certificate issuer.
// A nil issuer retains the ordinary X.509 signing and storage path.
func (a *Authority) signX509WithIssuer(ctx context.Context, csr *x509.CertificateRequest,
	signOpts provisioner.SignOptions,
	issuer func(*x509.Certificate, provisioner.Interface, *casapi.ProvisionerInfo) ([]*x509.Certificate, error),
	extraOpts ...provisioner.SignOption,
) ([]*x509.Certificate, provisioner.Interface, error) {
	return a.renderX509(ctx, csr, signOpts, nil, issuer, extraOpts...)
}

func (a *Authority) renderX509(ctx context.Context, csr *x509.CertificateRequest,
	signOpts provisioner.SignOptions, route *nativeRoute,
	issuer func(*x509.Certificate, provisioner.Interface, *casapi.ProvisionerInfo) ([]*x509.Certificate, error),
	extraOpts ...provisioner.SignOption,
) ([]*x509.Certificate, provisioner.Interface, error) {
	var (
		certOptions    []x509util.Option
		certValidators []provisioner.CertificateValidator
		certModifiers  []provisioner.CertificateModifier
		certEnforcers  []provisioner.CertificateEnforcer
	)

	opts := []any{errs.WithKeyVal("csr", csr), errs.WithKeyVal("signOptions", signOpts)}
	if csr == nil {
		return nil, nil, errs.BadRequestErr(errors.New("certificate request is absent"), "invalid certificate request")
	}
	if a.UsesIssuerRuntime() && (route == nil || issuer == nil) {
		return nil, nil, ErrRevisionRequired
	}
	if route != nil {
		// The typed request owns the verified bytes, including signatures
		// that the standard library cannot represent.
		verified, err := route.request.SignatureProjection()
		if err != nil || !bytes.Equal(verified.Raw, csr.Raw) {
			return nil, nil, errs.BadRequest("invalid routed request")
		}
		csr = verified
	} else if err := csr.CheckSignature(); err != nil {
		return nil, nil, errs.ApplyOptions(
			errs.BadRequestErr(err, "invalid certificate request"),
			opts...,
		)
	}
	profile := ""
	if a.config.AuthorityConfig != nil {
		profile = a.config.AuthorityConfig.X509Profile
	}
	if route != nil {
		profile = route.profile
	}
	if route == nil {
		if err := a.validateNativeCSR(profile, csr, extraOpts...); err != nil {
			return nil, nil, errs.ApplyOptions(
				errs.BadRequestErr(err, "invalid certificate request"),
				opts...,
			)
		}
	}

	// Set backdate with the configured value
	signOpts.Backdate = a.config.AuthorityConfig.Backdate.Duration

	var (
		prov       provisioner.Interface
		pInfo      *casapi.ProvisionerInfo
		attData    *provisioner.AttestationData
		webhookCtl webhookController
	)
	for _, op := range extraOpts {
		switch k := op.(type) {
		// Capture current provisioner
		case provisioner.Interface:
			if err := a.validateIssuanceProvisionerProfile(profile, k); err != nil {
				return nil, nil, errs.ForbiddenErr(err, "X.509 profile is not available for this provisioner")
			}
			prov = k
			pInfo = &casapi.ProvisionerInfo{
				ID:   prov.GetID(),
				Type: prov.GetType().String(),
				Name: prov.GetName(),
			}
		// Adds new options to NewCertificate
		case provisioner.CertificateOptions:
			certOptions = append(certOptions, k.Options(signOpts)...)

		// Validate the given certificate request.
		case provisioner.CertificateRequestValidator:
			if err := k.Valid(csr); err != nil {
				return nil, prov, errs.ApplyOptions(
					errs.ForbiddenErr(err, "error validating certificate request"),
					opts...,
				)
			}

		// Validates the unsigned certificate template.
		case provisioner.CertificateValidator:
			certValidators = append(certValidators, k)

		// Modifies a certificate before validating it.
		case provisioner.CertificateModifier:
			certModifiers = append(certModifiers, k)

		// Modifies a certificate after validating it.
		case provisioner.CertificateEnforcer:
			certEnforcers = append(certEnforcers, k)

		// Extra information from ACME attestations.
		case provisioner.AttestationData:
			attData = &k

		// Capture the provisioner's webhook controller
		case webhookController:
			webhookCtl = k

		default:
			return nil, prov, errs.InternalServer("authority.Sign; invalid extra option type %T", append([]any{k}, opts...)...)
		}
	}
	if err := a.validateIssuanceProvisionerProfile(profile, prov); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "X.509 profile is not available for this provisioner")
	}

	if route != nil {
		if err := a.authorizeRoutedSubject(route, profile, csr.PublicKey, prov); err != nil {
			return nil, prov, errs.Forbidden("signature subject profile is not authorized")
		}
	}
	if err := a.callEnrichingWebhooksX509(ctx, prov, webhookCtl, attData, csr); err != nil {
		return nil, prov, errs.ApplyOptions(
			errs.ForbiddenErr(err, "%s", err.Error()),
			errs.WithKeyVal("csr", csr),
			errs.WithKeyVal("signOptions", signOpts),
		)
	}

	var crt *x509util.Certificate
	var err error
	if route != nil {
		crt, err = signatureModel(route.request, certOptions...)
	} else {
		crt, err = x509util.NewCertificate(csr, certOptions...)
	}
	if err != nil {
		var te *x509util.TemplateError
		switch {
		case errors.As(err, &te):
			return nil, prov, errs.ApplyOptions(
				errs.BadRequestErr(err, "%s", err.Error()),
				errs.WithKeyVal("csr", csr),
				errs.WithKeyVal("signOptions", signOpts),
			)
		case strings.HasPrefix(err.Error(), "error unmarshaling certificate"):
			// explicitly check for unmarshaling errors, which are most probably caused by JSON template (syntax) errors
			return nil, prov, errs.InternalServerErr(templatingError(err),
				errs.WithKeyVal("csr", csr),
				errs.WithKeyVal("signOptions", signOpts),
				errs.WithMessage("error applying certificate template"),
			)
		default:
			return nil, prov, errs.Wrap(http.StatusInternalServerError, err, "authority.Sign", opts...)
		}
	}

	// Certificate modifiers before validation
	leaf := crt.GetCertificate()

	// Set default subject
	if err := withDefaultASN1DN(a.config.AuthorityConfig.Template).Modify(leaf, signOpts); err != nil {
		return nil, prov, errs.ApplyOptions(
			errs.ForbiddenErr(err, "error creating certificate"),
			opts...,
		)
	}

	for _, m := range certModifiers {
		if err := m.Modify(leaf, signOpts); err != nil {
			return nil, prov, errs.ApplyOptions(
				errs.ForbiddenErr(err, "error creating certificate"),
				opts...,
			)
		}
	}

	// Certificate validation.
	for _, v := range certValidators {
		if err := v.Valid(leaf, signOpts); err != nil {
			return nil, prov, errs.ApplyOptions(
				errs.ForbiddenErr(err, "error validating certificate"),
				opts...,
			)
		}
	}

	// Certificate modifiers after validation
	for _, m := range certEnforcers {
		if err = m.Enforce(leaf); err != nil {
			return nil, prov, errs.ApplyOptions(
				errs.ForbiddenErr(err, "error creating certificate"),
				opts...,
			)
		}
	}

	// Process injected modifiers after validation
	for _, m := range a.x509Enforcers {
		if err = m.Enforce(leaf); err != nil {
			return nil, prov, errs.ApplyOptions(
				errs.ForbiddenErr(err, "error creating certificate"),
				opts...,
			)
		}
	}

	if route != nil {
		if err := route.distributionPoint(leaf); err != nil {
			return nil, prov, err
		}
	} else if err := a.applyDistributionPoint(leaf); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "invalid CRL distribution point")
	}

	// Check if authority is allowed to sign the certificate
	if err = a.isAllowedToSignX509Certificate(leaf); err != nil {
		var ee *errs.Error
		if errors.As(err, &ee) {
			return nil, prov, errs.ApplyOptions(ee, opts...)
		}
		return nil, prov, errs.InternalServerErr(err,
			errs.WithKeyVal("csr", csr),
			errs.WithKeyVal("signOptions", signOpts),
			errs.WithMessage("error creating certificate"),
		)
	}

	// Send certificate to webhooks for authorization
	if err := a.callAuthorizingWebhooksX509(ctx, prov, webhookCtl, crt, leaf, attData); err != nil {
		return nil, prov, errs.ApplyOptions(
			errs.ForbiddenErr(err, "error creating certificate"),
			opts...,
		)
	}
	if (route != nil || hasSubjectPolicy(prov)) && (!matchesSignedSubjectKey(leaf.PublicKey, csr.RawSubjectPublicKeyInfo) || a.authorizeRoutedSubject(route, profile, leaf.PublicKey, prov) != nil) {
		return nil, prov, errs.Forbidden("certificate template changed the authorized subject key")
	}
	if err := a.checkRenderedProfile(profile, prov, provisioner.IssueX509, leaf, issuer != nil); err != nil {
		return nil, prov, err
	}
	if err := validateMLDSAIssuanceTemplate(profile, csr, leaf); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "invalid certificate template")
	}
	if issuer != nil {
		chain, err := issuer(leaf, prov, pInfo)
		return chain, prov, err
	}

	// Sign certificate
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore.Add(signOpts.Backdate))

	resp, err := a.x509CAService.CreateCertificate(&casapi.CreateCertificateRequest{
		Template:    leaf,
		CSR:         csr,
		Lifetime:    lifetime,
		Backdate:    signOpts.Backdate,
		Provisioner: pInfo,
	})
	if err != nil {
		return nil, prov, errs.Wrap(http.StatusInternalServerError, err, "authority.Sign; error creating certificate", opts...)
	}
	if err := a.validateMLDSAIssuanceResponse(profile, csr, resp); err != nil {
		return nil, prov, errs.InternalServerErr(err, errs.WithMessage("invalid CA certificate response"))
	}

	if resp == nil || resp.Certificate == nil {
		return nil, prov, errs.InternalServer("CAS response is incomplete")
	}
	if err := checkSignedUsages(prov, resp.Certificate.Raw); err != nil {
		return nil, prov, err
	}
	chain := append([]*x509.Certificate{resp.Certificate}, resp.CertificateChain...)

	// Wrap provisioner with extra information, if not nil
	if prov != nil {
		prov = wrapProvisioner(prov, attData)
	}

	// Store certificate in the db.
	if err := a.storeCertificate(prov, chain); err != nil && !errors.Is(err, db.ErrNotImplemented) {
		return nil, prov, errs.Wrap(http.StatusInternalServerError, err, "authority.Sign; error storing certificate in db", opts...)
	}

	return chain, prov, nil
}

// isAllowedToSignX509Certificate checks if the Authority is allowed
// to sign the X.509 certificate.
func (a *Authority) isAllowedToSignX509Certificate(cert *x509.Certificate) error {
	if err := a.constraintsEngine.ValidateCertificate(cert); err != nil {
		return err
	}
	if err := a.checkSQLAdminLease(); err != nil {
		return err
	}
	a.policyMutex.RLock()
	defer a.policyMutex.RUnlock()
	if err := a.configuredPolicy.IsX509CertificateAllowed(cert); err != nil {
		return err
	}
	return a.policyEngine.IsX509CertificateAllowed(cert)
}

// AreSANsAllowed evaluates the provided sans against the
// authority X.509 policy.
func (a *Authority) AreSANsAllowed(_ context.Context, sans []string) error {
	if err := a.checkSQLAdminLease(); err != nil {
		return err
	}
	a.policyMutex.RLock()
	defer a.policyMutex.RUnlock()
	if err := a.configuredPolicy.AreSANsAllowed(sans); err != nil {
		return err
	}
	return a.policyEngine.AreSANsAllowed(sans)
}
