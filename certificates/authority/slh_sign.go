// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// SLHX509Profile reports only an explicitly selected RFC 9909 issuer.
func (a *Authority) SLHX509Profile() (string, bool) {
	if a == nil || a.config == nil || a.config.AuthorityConfig == nil {
		return "", false
	}
	name := a.config.AuthorityConfig.X509Profile
	return name, capability.IsSLH(name)
}

func (a *Authority) slhCycleIssuerProfile() (string, bool) {
	name, selected := a.SLHX509Profile()
	return name, selected || name == "" || name == "classic" || capability.IsMLDSA(name)
}

// MaxSLHRequestBytes reports the configured SLH sign JSON body limit.
func (a *Authority) MaxSLHRequestBytes() int64 {
	if a == nil {
		return config.DefaultSLHRequestLimitBytes
	}
	return a.config.MaxSLHRequestBytes()
}

// SignSLHWithContext applies the existing Step-CA provisioner, template,
// constraints, webhooks and storage to a signed SLH or classical CSR. The
// issuer signs with its configured profile; an RFC 9909 subject CSR may be
// signed by a classical or available ML-DSA issuer.
func (a *Authority) SignSLHWithContext(ctx context.Context,
	request casapi.X509Request, signOpts provisioner.SignOptions,
	extraOpts ...provisioner.SignOption,
) ([]casapi.X509Certificate, error) {
	if a.mtcRole {
		return nil, errs.Forbidden("classical signing is unavailable in an MTC authority")
	}
	chain, prov, err := a.signSLH(ctx, request, signOpts, nil, nil,
		extraOpts...)
	var projected []*x509.Certificate
	if err == nil {
		projected, err = projectSLHChain(chain)
	}
	a.meter.X509Signed(projected, prov, err)
	return chain, err
}

// SignSLHWithContextClaim reserves one ACME signing effect after all local
// policy checks and immediately before the issuer service is invoked.
func (a *Authority) SignSLHWithContextClaim(ctx context.Context,
	request casapi.X509Request, signOpts provisioner.SignOptions,
	claim func(context.Context, []byte) error,
	stage func(context.Context, []casapi.X509Certificate) error,
	extraOpts ...provisioner.SignOption,
) ([]casapi.X509Certificate, error) {
	if a.mtcRole || claim == nil || stage == nil {
		return nil, errs.Forbidden("SLH ACME signing claim is unavailable")
	}
	chain, prov, err := a.signSLH(ctx, request, signOpts,
		claim, stage, extraOpts...)
	var projected []*x509.Certificate
	if err == nil {
		projected, err = projectSLHChain(chain)
	}
	a.meter.X509Signed(projected, prov, err)
	return chain, err
}

func (a *Authority) signSLH(ctx context.Context, request casapi.X509Request,
	signOpts provisioner.SignOptions,
	claim func(context.Context, []byte) error,
	stage func(context.Context, []casapi.X509Certificate) error,
	extraOpts ...provisioner.SignOption,
) ([]casapi.X509Certificate, provisioner.Interface, error) {
	if a.UsesIssuerRuntime() {
		return nil, nil, ErrRevisionRequired
	}
	name, slhIssuer := a.SLHX509Profile()
	_, slhSubjectErr := request.SLH()
	if !slhIssuer && (slhSubjectErr != nil ||
		name != "" && name != "classic" && !capability.IsMLDSA(name)) {
		return nil, nil, &capability.Error{
			Code:   capability.NotIntegratedCode,
			Reason: "SLH subject is unavailable for this X.509 issuer",
		}
	}
	var projectedCSR *x509.CertificateRequest
	var modelFactory func(...x509util.Option) (*x509util.Certificate, error)
	if slhRequest, err := request.SLH(); err == nil {
		projectedCSR, err = slhRequest.Metadata()
		if err != nil || projectedCSR == nil || slhRequest.VerifySignature() != nil {
			return nil, nil, errs.BadRequest("invalid SLH CSR")
		}
		projectedCSR.PublicKey = slhRequest.PublicKey()
		projectedCSR.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
		modelFactory = func(options ...x509util.Option) (*x509util.Certificate, error) {
			return x509util.NewCertificateFromSLHRequest(slhRequest, options...)
		}
	} else if classicRequest, err := request.Classic(); err == nil &&
		classicRequest != nil && classicRequest.CheckSignature() == nil {
		projectedCSR = classicRequest
		modelFactory = func(options ...x509util.Option) (*x509util.Certificate, error) {
			return x509util.NewCertificate(classicRequest, options...)
		}
	} else {
		return nil, nil, errs.BadRequest("invalid certificate request for SLH issuer")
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
				return nil, nil, errs.Forbidden("multiple signing provisioners")
			}
			if err := a.validateIssuanceProvisionerProfile(
				a.config.AuthorityConfig.X509Profile, selected); err != nil {
				return nil, nil, errs.ForbiddenErr(err,
					"X.509 profile is not available for this provisioner")
			}
			prov = selected
		case provisioner.CertificateOptions:
			certificateOptions = append(certificateOptions, selected.Options(signOpts)...)
		case provisioner.CertificateRequestValidator:
			if err := selected.Valid(projectedCSR); err != nil {
				return nil, prov, errs.ForbiddenErr(err,
					"error validating certificate request")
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
			return nil, prov, errs.InternalServer("invalid SLH sign option type %T", selected)
		}
	}
	if err := a.validateIssuanceProvisionerProfile(
		a.config.AuthorityConfig.X509Profile, prov); err != nil {
		return nil, prov, errs.ForbiddenErr(err,
			"X.509 profile is not available for this provisioner")
	}
	_, acme := prov.(*provisioner.ACME)
	if acme != (claim != nil) {
		return nil, prov, errs.Forbidden("SLH ACME issuance requires an authorized order")
	}
	if provider, ok := prov.(*provisioner.X5C); ok && slhSubjectErr == nil &&
		(provider == nil || verifiedX5C != provider) {
		return nil, prov, errs.Forbidden("SLH X5C issuance requires a verified proof")
	}
	if err := a.authorizeSignatureSubject(name, projectedCSR.PublicKey, prov); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "certificate subject profile is not authorized")
	}
	if err := a.callEnrichingWebhooksX509(ctx, prov, webhookCtl,
		attData, projectedCSR); err != nil {
		return nil, prov, errs.ForbiddenErr(err,
			"error enriching SLH certificate")
	}
	model, err := modelFactory(certificateOptions...)
	if err != nil {
		return nil, prov, errs.BadRequestErr(err,
			"error applying SLH certificate template")
	}
	leaf := model.GetCertificate()
	if err := withDefaultASN1DN(a.config.AuthorityConfig.Template).Modify(
		leaf, signOpts); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "error creating SLH certificate")
	}
	for _, modifier := range modifiers {
		if err := modifier.Modify(leaf, signOpts); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "error creating SLH certificate")
		}
	}
	for _, validator := range validators {
		if err := validator.Valid(leaf, signOpts); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "error validating SLH certificate")
		}
	}
	for _, enforcer := range enforcers {
		if err := enforcer.Enforce(leaf); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "error creating SLH certificate")
		}
	}
	for _, enforcer := range a.x509Enforcers {
		if err := enforcer.Enforce(leaf); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "error creating SLH certificate")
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
		return nil, prov, errs.InternalServer("SLH issuer name constraints are unavailable")
	}
	if err := a.isAllowedToSignX509Certificate(leaf); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "SLH certificate is not allowed")
	}
	if err := composite.ValidateSLHCertificateNames(leaf, issuerDERLimits); err != nil {
		return nil, prov, errs.BadRequestErr(err,
			"invalid SLH certificate names")
	}
	if err := a.callAuthorizingWebhooksX509(ctx, prov, webhookCtl,
		model, leaf, attData); err != nil {
		return nil, prov, errs.ForbiddenErr(err,
			"error authorizing SLH certificate")
	}
	if !matchesSignedSubjectKey(leaf.PublicKey, projectedCSR.RawSubjectPublicKeyInfo) || a.authorizeSignatureSubject(name, leaf.PublicKey, prov) != nil {
		return nil, prov, errs.Forbidden("SLH certificate template changed the subject key")
	}
	if err := a.checkRenderedPolicy(prov, provisioner.IssueX509, leaf); err != nil {
		return nil, prov, err
	}
	service, ok := a.x509CAService.(casapi.SLHCertificateAuthorityService)
	if !ok {
		return nil, prov, errs.InternalServer("SLH issuer CAS is unavailable")
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore.Add(signOpts.Backdate))
	storeProvisioner := prov
	if prov != nil {
		storeProvisioner = wrapProvisioner(prov, attData)
	}
	var certificateDataJSON []byte
	var exactStore *db.DB
	if claim != nil {
		if _, external := a.adminDB.(interface {
			StoreCertificateChain(provisioner.Interface, ...*x509.Certificate) error
		}); external {
			return nil, prov, errs.InternalServer("SLH ACME authority store is not local")
		}
		if _, external := a.adminDB.(interface {
			StoreCertificateChain(...*x509.Certificate) error
		}); external {
			return nil, prov, errs.InternalServer("SLH ACME authority store is not local")
		}
		var ok bool
		exactStore, ok = a.db.(*db.DB)
		if !ok {
			return nil, prov, errs.InternalServer("SLH ACME authority store is unavailable")
		}
		certificateDataJSON, err = preauthorizedCertificateData(storeProvisioner)
		if err != nil {
			return nil, prov, err
		}
		if err := claim(ctx, certificateDataJSON); err != nil {
			return nil, prov, err
		}
	}
	response, err := service.CreateSLHCertificate(&casapi.CreateSLHCertificateRequest{
		Template: leaf, CSR: request, Lifetime: lifetime, Backdate: signOpts.Backdate,
	})
	if err != nil || response == nil || len(response.CertificateChain) == 0 {
		return nil, prov, errs.InternalServer("SLH certificate signing failed")
	}
	issued, err := response.Certificate.SLH()
	if err != nil || !bytes.Equal(issued.SubjectPublicKeyInfoDER(),
		projectedCSR.RawSubjectPublicKeyInfo) {
		return nil, prov, errs.InternalServer("signed SLH certificate subject is invalid")
	}
	if len(a.intermediateX509Certs) == 0 ||
		!bytes.Equal(response.CertificateChain[0].RawDER(),
			a.intermediateX509Certs[0].Raw) ||
		!verifyIssuedSLHPath(a, chainFromSLHResponse(response), slhIssuer) {
		return nil, prov, errs.InternalServer("signed SLH certificate issuer is invalid")
	}
	if err := checkSignedUsages(prov, response.Certificate.RawDER()); err != nil {
		return nil, prov, err
	}
	chain := append([]casapi.X509Certificate{response.Certificate},
		response.CertificateChain...)
	projected, err := projectSLHChain(chain)
	if err != nil {
		return nil, prov, errs.InternalServer("signed SLH chain is invalid")
	}
	resultContext := ctx
	if stage != nil || claim != nil {
		var cancelResult context.CancelFunc
		resultContext, cancelResult = a.preauthorizedResultContext(ctx)
		defer cancelResult()
	}
	if stage != nil {
		if err := stage(resultContext, chain); err != nil {
			return nil, prov, err
		}
	}
	if claim != nil {
		chainDER := make([][]byte, 0, len(chain))
		for _, item := range chain {
			chainDER = append(chainDER, item.RawDER())
		}
		if err := exactStore.EnsureExactSLHACMECertificate(resultContext,
			db.ExactSLHACMECertificate{
				Serial:              projected[0].SerialNumber.String(),
				ProvisionerID:       storeProvisioner.GetID(),
				ChainDER:            chainDER,
				CertificateDataJSON: certificateDataJSON,
			}); err != nil {
			return nil, storeProvisioner, errs.Wrap(http.StatusInternalServerError,
				err, "error storing exact SLH ACME certificate")
		}
	} else if err := a.storeCertificate(storeProvisioner, projected); err != nil &&
		!errors.Is(err, db.ErrNotImplemented) {
		return nil, storeProvisioner, errs.Wrap(http.StatusInternalServerError, err,
			"error storing SLH certificate")
	}
	return chain, storeProvisioner, nil
}

func chainFromSLHResponse(response *casapi.CreateSLHCertificateResponse) []casapi.X509Certificate {
	return append([]casapi.X509Certificate{response.Certificate}, response.CertificateChain...)
}

func verifyIssuedSLHPath(a *Authority, chain []casapi.X509Certificate,
	slhIssuer bool,
) bool {
	chainDER := make([][]byte, 0, len(chain))
	for _, item := range chain {
		chainDER = append(chainDER, item.RawDER())
	}
	return verifyIssuedSLHPathDER(a, chainDER, slhIssuer, time.Now())
}

func verifyIssuedSLHPathDER(a *Authority, chain [][]byte,
	slhIssuer bool, at time.Time,
) bool {
	if len(chain) < 2 || len(chain) > composite.MaxTransportCertificates ||
		len(a.rootX509Certs) == 0 || at.IsZero() ||
		composite.CheckTransportChain(chain) != nil {
		return false
	}
	for _, root := range a.rootX509Certs {
		if root == nil {
			continue
		}
		path := make([][]byte, 0, len(chain))
		for i := len(chain) - 1; i >= 0; i-- {
			der := chain[i]
			if i == len(chain)-1 && bytes.Equal(der, root.Raw) {
				continue
			}
			path = append(path, der)
		}
		if len(path) == 0 {
			continue
		}
		options := composite.ChainOptions{
			Time: at, DERLimits: issuerDERLimits,
			MaxCertificates: len(path) + 1, MaxCRLs: 1,
			MaxPolicyWork: 10000, MaxNameWork: 10000,
		}
		if slhIssuer {
			options.Purpose = x509.ExtKeyUsageAny
			if _, err := composite.VerifyMixedChainForRenewalWithoutRevocation(
				root.Raw, path, options); err == nil {
				return true
			}
			continue
		}
		for _, purpose := range []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth,
			x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageEmailProtection,
			x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageOCSPSigning,
		} {
			options.Purpose = purpose
			if _, err := composite.VerifyMixedChainWithoutRevocation(root.Raw,
				path, options); err == nil {
				return true
			}
		}
	}
	return false
}

func projectSLHChain(chain []casapi.X509Certificate) ([]*x509.Certificate, error) {
	result := make([]*x509.Certificate, 0, len(chain))
	for _, item := range chain {
		metadata, err := composite.ParseMixedCertificate(item.RawDER(), issuerDERLimits)
		if err != nil {
			return nil, err
		}
		result = append(result, metadata)
	}
	return result, nil
}
