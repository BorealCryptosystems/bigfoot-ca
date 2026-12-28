package authority

import (
	"context"
	"crypto/x509"
	"math/big"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// SignCompositeWithContext applies the Step-CA provisioner and certificate
// policies to a verified composite CSR. The returned DER retains both
// signatures; projected Go X.509 objects are used only for policy metadata.
func (a *Authority) SignCompositeWithContext(
	ctx context.Context,
	request casapi.X509Request,
	signOpts provisioner.SignOptions,
	extraOpts ...provisioner.SignOption,
) ([]casapi.X509Certificate, error) {
	if a.mtcRole {
		return nil, errs.Forbidden("classical signing is unavailable in an MTC authority")
	}
	chain, prov, err := a.signComposite(ctx, request, signOpts, extraOpts...)
	var projected []*x509.Certificate
	if err == nil {
		for _, item := range chain {
			certificate, parseErr := x509.ParseCertificate(item.RawDER())
			if parseErr != nil {
				err = parseErr
				break
			}
			projected = append(projected, certificate)
		}
	}
	a.meter.X509Signed(projected, prov, err)
	return chain, err
}

// CompositeX509Profile reports only an explicitly selected composite CA
// profile. HTTP handlers use it to select the typed DER path before decoding.
func (a *Authority) CompositeX509Profile() (string, bool) {
	if a == nil || a.config == nil || a.config.AuthorityConfig == nil {
		return "", false
	}
	name := a.config.AuthorityConfig.X509Profile
	return name, capability.IsComposite(name)
}

// MaxCompositeRequestBytes returns this authority's limit for composite HTTP
// sign and rekey JSON bodies.
func (a *Authority) MaxCompositeRequestBytes() int64 {
	if a == nil {
		return config.DefaultCompositeRequestLimitBytes
	}
	return a.config.MaxCompositeRequestBytes()
}

// MaxCompositeLifecycleBytes bounds the JSON proof and optional replacement
// CSR without widening the ordinary composite signing request limit.
func (a *Authority) MaxCompositeLifecycleBytes() int64 {
	if a == nil || a.config == nil {
		return config.DefaultCompositeLifecycleLimitBytes
	}
	return a.config.MaxCompositeLifecycleBytes()
}

// Authorization options must come from the active provisioner. A replacement
// keeps its ID, so matching the ID or checking the former policy is insufficient.
func (a *Authority) permitsCompositeSubject(prov provisioner.Interface, issuer, subject composite.Profile) bool {
	issuerName, _ := issuer.Name()
	subjectName, _ := subject.Name()
	return a.permitsSignatureSubject(prov, issuerName, subjectName)
}

func (a *Authority) permitsSignatureSubject(prov provisioner.Interface, issuer, subject string) bool {
	return a.activeX509Provisioner(prov) && provisioner.AllowsSignatureSubject(provisioner.AuthenticatedProvisioner(prov), issuer, subject)
}

func (a *Authority) signComposite(
	ctx context.Context,
	request casapi.X509Request,
	signOpts provisioner.SignOptions,
	extraOpts ...provisioner.SignOption,
) ([]casapi.X509Certificate, provisioner.Interface, error) {
	return a.signCompositeWithPrepared(ctx, request, signOpts, nil,
		extraOpts...)
}

func (a *Authority) signCompositeWithPrepared(
	ctx context.Context,
	request casapi.X509Request,
	signOpts provisioner.SignOptions,
	prepared *preauthorizedCompositeSign,
	extraOpts ...provisioner.SignOption,
) ([]casapi.X509Certificate, provisioner.Interface, error) {
	if a.UsesIssuerRuntime() {
		return nil, nil, ErrRevisionRequired
	}
	if a == nil || a.config == nil || a.config.AuthorityConfig == nil || a.mtcRole || a.config.RAOperations != nil {
		return nil, nil, errs.Forbidden("composite signing is unavailable")
	}
	if a.retiredIssuer != nil {
		return nil, nil, errs.Forbidden("issuer retired")
	}
	issuerName, compositeIssuer := a.CompositeX509Profile()
	projectedCSR, err := request.SignatureProjection()
	if err != nil {
		return nil, nil, errs.BadRequest("invalid signed request")
	}
	subjectName, err := provisioner.SignatureSubjectName(projectedCSR.PublicKey)
	if err != nil || !compositeIssuer && !capability.IsComposite(subjectName) {
		return nil, nil, errs.BadRequest("invalid subject for composite issuance")
	}
	signOpts.Backdate = a.config.AuthorityConfig.Backdate.Duration

	var (
		certificateOptions []x509util.Option
		validators         []provisioner.CertificateValidator
		modifiers          []provisioner.CertificateModifier
		enforcers          []provisioner.CertificateEnforcer
		prov               provisioner.Interface
		attData            *provisioner.AttestationData
		webhookCtl         webhookController
		verifiedX5C        *provisioner.X5C
	)
	for _, option := range extraOpts {
		switch selected := option.(type) {
		case verifiedSLHSignProvider:
			verifiedX5C = selected.provider
		case provisioner.Interface:
			if prov != nil {
				return nil, nil, errs.Forbidden("ambiguous signing provisioner")
			}
			if err := a.validateIssuanceProvisionerProfile(a.config.AuthorityConfig.X509Profile, selected); err != nil {
				return nil, nil, errs.ForbiddenErr(err, "X.509 profile is not available for this provisioner")
			}
			prov = selected
		case provisioner.CertificateOptions:
			certificateOptions = append(certificateOptions, selected.Options(signOpts)...)
		case provisioner.CertificateRequestValidator:
			if err := selected.Valid(projectedCSR); err != nil {
				return nil, prov, errs.ForbiddenErr(err, "error validating certificate request")
			}
		case provisioner.CertificateValidator:
			validators = append(validators, selected)
		case provisioner.CertificateModifier:
			modifiers = append(modifiers, selected)
		case provisioner.CertificateEnforcer:
			enforcers = append(enforcers, selected)
		case provisioner.AttestationData:
			attData = &selected
		case webhookController:
			webhookCtl = selected
		default:
			return nil, prov, errs.InternalServer("invalid composite sign option type %T", selected)
		}
	}
	if err := a.validateIssuanceProvisionerProfile(a.config.AuthorityConfig.X509Profile, prov); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "X.509 profile is not available for this provisioner")
	}
	if !a.permitsSignatureSubject(prov, issuerName, subjectName) {
		return nil, prov, errs.Forbidden("signature subject profile is not authorized")
	}
	if provider, ok := prov.(*provisioner.X5C); ok && capability.IsSLH(subjectName) &&
		(provider == nil || verifiedX5C != provider) {
		return nil, prov, errs.Forbidden("SLH X5C issuance requires a verified proof")
	}
	if err := a.callEnrichingWebhooksX509(ctx, prov, webhookCtl, attData, projectedCSR); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "error enriching composite certificate")
	}
	model, err := signatureModel(request, certificateOptions...)
	if err != nil {
		return nil, prov, errs.BadRequestErr(err, "error applying composite certificate template")
	}
	leaf := model.GetCertificate()
	if err := withDefaultASN1DN(a.config.AuthorityConfig.Template).Modify(leaf, signOpts); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "error creating composite certificate")
	}
	for _, modifier := range modifiers {
		if err := modifier.Modify(leaf, signOpts); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "error creating composite certificate")
		}
	}
	for _, validator := range validators {
		if err := validator.Valid(leaf, signOpts); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "error validating composite certificate")
		}
	}
	for _, enforcer := range enforcers {
		if err := enforcer.Enforce(leaf); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "error creating composite certificate")
		}
	}
	for _, enforcer := range a.x509Enforcers {
		if err := enforcer.Enforce(leaf); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "error creating composite certificate")
		}
	}
	if a.config.CRL.IsEnabled() {
		point := a.config.CRL.IDPurl
		if point == "" {
			point = a.config.Audience("/1.0/crl")[0]
		}
		found := false
		for _, existing := range leaf.CRLDistributionPoints {
			if existing == point {
				found = true
				break
			}
		}
		if !found {
			leaf.CRLDistributionPoints = append(leaf.CRLDistributionPoints, point)
		}
	}
	if a.constraintsEngine == nil {
		return nil, prov, errs.InternalServer("composite issuer name constraints are unavailable")
	}
	if err := a.isAllowedToSignX509Certificate(leaf); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "composite certificate is not allowed")
	}
	if err := a.callAuthorizingWebhooksX509(ctx, prov, webhookCtl, model, leaf, attData); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "error authorizing composite certificate")
	}
	// An authorizing webhook may have run while the operator replaced the
	// provisioner. Re-check before handing the request to the signer.
	if !a.currentSigningPath() || !a.permitsSignatureSubject(prov, issuerName, subjectName) {
		return nil, prov, errs.Forbidden("signing path or provisioner is no longer authorized")
	}
	if err := a.checkRenderedPolicy(prov, provisioner.IssueX509, leaf); err != nil {
		return nil, prov, err
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore.Add(signOpts.Backdate))
	signRequest := &casapi.CreateCompositeCertificateRequest{
		Template: leaf, CSR: request, Lifetime: lifetime, Backdate: signOpts.Backdate, Limits: issuerDERLimits,
	}
	var response *casapi.CreateCompositeCertificateResponse
	if prepared != nil {
		if leaf.SerialNumber != nil &&
			leaf.SerialNumber.Cmp(prepared.serial) != 0 {
			return nil, prov, errs.Forbidden("composite template changed the reserved serial")
		}
		leaf.SerialNumber = new(big.Int).Set(prepared.serial)
		response, err = prepared.issuer.CreateCompositeCertificate(signRequest,
			prepared.claim)
	} else {
		service, ok := a.x509CAService.(casapi.CompositeCertificateAuthorityService)
		if !ok {
			return nil, prov, &capability.Error{
				Code:   capability.NotIntegratedCode,
				Reason: capability.CompositeIssuerReason,
			}
		}
		response, err = service.CreateCompositeCertificate(signRequest)
	}
	if err != nil {
		return nil, prov, errs.Wrap(http.StatusInternalServerError, err, "error signing composite certificate")
	}
	if response == nil || len(response.CertificateChain) == 0 {
		return nil, prov, errs.InternalServer("composite CA response is incomplete")
	}
	if err := a.checkSignatureResult(request, response.Certificate, response.CertificateChain); err != nil {
		return nil, prov, errs.InternalServerErr(err, errs.WithMessage("invalid signed certificate or issuer"))
	}
	if err := checkSignedUsages(prov, response.Certificate.RawDER()); err != nil {
		return nil, prov, err
	}
	chain := append([]casapi.X509Certificate{response.Certificate}, response.CertificateChain...)
	if err := checkCompositeTransportChain(chain); err != nil {
		return nil, prov, errs.InternalServerErr(err)
	}
	if prepared != nil {
		if prov != nil {
			prov = wrapProvisioner(prov, attData)
		}
		data, err := preauthorizedCertificateData(prov)
		if err != nil {
			return nil, prov, err
		}
		der := make([][]byte, len(chain))
		for index, certificate := range chain {
			der[index] = certificate.RawDER()
		}
		resultContext, cancel := a.preauthorizedResultContext(ctx)
		defer cancel()
		if err := prepared.afterSign(resultContext, der, data); err != nil {
			return nil, prov, err
		}
		return chain, prov, nil
	}
	if requiresMixedStore(chain) {
		if prov != nil {
			prov = wrapProvisioner(prov, attData)
		}
		if err := a.storeMixedChain(prov, chain); err != nil {
			return nil, prov, errs.InternalServerErr(err)
		}
		return chain, prov, nil
	}
	store, ok := a.db.(db.CompositeCertificateStorer)
	if !ok {
		return nil, prov, errs.InternalServer("composite certificate database is unavailable")
	}
	if prov != nil {
		prov = wrapProvisioner(prov, attData)
	}
	verified := make([]*composite.Certificate, 0, len(chain))
	for _, item := range chain {
		certificate, err := item.Composite()
		if err != nil {
			return nil, prov, errs.InternalServerErr(err, errs.WithMessage("invalid composite certificate chain"))
		}
		verified = append(verified, certificate)
	}
	if err := store.StoreCompositeCertificateChain(prov, verified...); err != nil {
		return nil, prov, errs.InternalServerErr(err, errs.WithMessage("error storing composite certificate"))
	}
	return chain, prov, nil
}
