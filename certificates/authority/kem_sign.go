// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// SignKEMWithContext signs an ACME-authorized ML-KEM subject. The caller must
// first reserve the PoP order. The unsigned request below is policy metadata,
// never a substitute for possession proof or a signed CSR.
func (a *Authority) SignKEMWithContext(ctx context.Context,
	subject *mlkem.PublicKey, template *x509.Certificate,
	signOpts provisioner.SignOptions,
	reserve func(context.Context) error,
	beforeStore func(context.Context, []*x509.Certificate) error,
	extraOpts ...provisioner.SignOption,
) ([]*x509.Certificate, error) {
	if a.mtcRole {
		return nil, errs.Forbidden("ML-KEM issuance is unavailable in an MTC authority")
	}
	chain, prov, err := a.signKEM(ctx, subject, template, signOpts,
		reserve, beforeStore, extraOpts...)
	if a != nil && a.meter != nil {
		a.meter.X509Signed(chain, prov, err)
	}
	return chain, err
}

func (a *Authority) signKEM(ctx context.Context,
	subject *mlkem.PublicKey, template *x509.Certificate,
	signOpts provisioner.SignOptions,
	reserve func(context.Context) error,
	beforeStore func(context.Context, []*x509.Certificate) error,
	extraOpts ...provisioner.SignOption,
) ([]*x509.Certificate, provisioner.Interface, error) {
	if a.UsesIssuerRuntime() {
		return nil, nil, ErrRevisionRequired
	}
	if a == nil || a.config == nil || a.config.AuthorityConfig == nil ||
		ctx == nil || ctx.Err() != nil || subject == nil || template == nil ||
		reserve == nil || beforeStore == nil ||
		a.x509CAService == nil {
		return nil, nil, errs.BadRequest("invalid ML-KEM signing context")
	}
	if a.retiredIssuer != nil {
		return nil, nil, errs.Forbidden("issuer retired")
	}
	if !a.KEMPoPRecoveryAvailable() {
		return nil, nil, errs.InternalServer(
			"ML-KEM PoP requires recoverable local authority storage")
	}
	spki, err := mlkem.MarshalSPKI(subject)
	if err != nil {
		return nil, nil, errs.BadRequestErr(err, "invalid ML-KEM subject key")
	}
	service, ok := a.x509CAService.(casapi.KEMCertificateAuthorityService)
	if !ok {
		return nil, nil, errs.InternalServer("ML-KEM certificate issuer is unavailable")
	}
	profile := a.config.AuthorityConfig.X509Profile
	signOpts.Backdate = a.config.AuthorityConfig.Backdate.Duration
	request := &x509.CertificateRequest{
		Subject:                 template.Subject,
		DNSNames:                append([]string(nil), template.DNSNames...),
		IPAddresses:             append(template.IPAddresses[:0:0], template.IPAddresses...),
		PublicKey:               subject,
		PublicKeyAlgorithm:      x509.UnknownPublicKeyAlgorithm,
		RawSubjectPublicKeyInfo: spki,
	}
	var (
		certificateOptions []x509util.Option
		validators         []provisioner.CertificateValidator
		modifiers          []provisioner.CertificateModifier
		enforcers          []provisioner.CertificateEnforcer
		prov               provisioner.Interface
		pInfo              *casapi.ProvisionerInfo
		webhookCtl         webhookController
	)
	for _, option := range extraOpts {
		switch selected := option.(type) {
		case provisioner.Interface:
			if err := a.validateIssuanceProvisionerProfile(profile, selected); err != nil {
				return nil, nil, errs.ForbiddenErr(err,
					"ML-KEM profile is unavailable for this provisioner")
			}
			prov = selected
			pInfo = &casapi.ProvisionerInfo{
				ID: prov.GetID(), Type: prov.GetType().String(),
				Name: prov.GetName(),
			}
		case provisioner.CertificateOptions:
			certificateOptions = append(certificateOptions,
				selected.Options(signOpts)...)
		case provisioner.CertificateRequestValidator:
			if err := selected.Valid(request); err != nil {
				return nil, prov, errs.ForbiddenErr(err,
					"ML-KEM subject metadata is invalid")
			}
		case provisioner.CertificateValidator:
			validators = append(validators, selected)
		case provisioner.CertificateModifier:
			modifiers = append(modifiers, selected)
		case provisioner.CertificateEnforcer:
			enforcers = append(enforcers, selected)
		case webhookController:
			webhookCtl = selected
		default:
			return nil, prov, errs.InternalServer(
				"invalid ML-KEM sign option type %T", selected)
		}
	}
	if prov == nil {
		return nil, nil, errs.Forbidden("ML-KEM provisioner is absent")
	}
	if err := a.callEnrichingWebhooksX509(ctx, prov, webhookCtl,
		nil, request); err != nil {
		return nil, prov, errs.ForbiddenErr(err,
			"error enriching ML-KEM certificate")
	}
	model, err := x509util.NewCertificateFromX509(template,
		certificateOptions...)
	if err != nil {
		return nil, prov, errs.BadRequestErr(err,
			"error applying ML-KEM certificate template")
	}
	leaf := model.GetCertificate()
	leaf.PublicKey = subject
	leaf.PublicKeyAlgorithm = x509.UnknownPublicKeyAlgorithm
	leaf.RawSubjectPublicKeyInfo = spki
	if err := withDefaultASN1DN(a.config.AuthorityConfig.Template).Modify(
		leaf, signOpts); err != nil {
		return nil, prov, errs.ForbiddenErr(err,
			"error creating ML-KEM certificate")
	}
	for _, modifier := range modifiers {
		if err := modifier.Modify(leaf, signOpts); err != nil {
			return nil, prov, errs.ForbiddenErr(err,
				"error modifying ML-KEM certificate")
		}
	}
	for _, validator := range validators {
		if err := validator.Valid(leaf, signOpts); err != nil {
			return nil, prov, errs.ForbiddenErr(err,
				"error validating ML-KEM certificate")
		}
	}
	for _, enforcer := range enforcers {
		if err := enforcer.Enforce(leaf); err != nil {
			return nil, prov, errs.ForbiddenErr(err,
				"error enforcing ML-KEM certificate")
		}
	}
	for _, enforcer := range a.x509Enforcers {
		if err := enforcer.Enforce(leaf); err != nil {
			return nil, prov, errs.ForbiddenErr(err,
				"error enforcing ML-KEM authority policy")
		}
	}
	if err := validateKEMOrderIdentity(template, leaf); err != nil {
		return nil, prov, errs.ForbiddenErr(err,
			"ML-KEM template changes authorized identity")
	}
	if leaf.IsCA ||
		leaf.KeyUsage != x509.KeyUsageKeyEncipherment {
		return nil, prov, errs.Forbidden(
			"RFC 9935 ML-KEM leaf requires only keyEncipherment")
	}
	var distributionPoint string
	if a.config.CRL.IsEnabled() {
		distributionPoint = a.config.CRL.IDPurl
		if distributionPoint == "" {
			distributionPoint = a.config.Audience("/1.0/crl")[0]
		}
		for _, extension := range leaf.ExtraExtensions {
			if extension.Id.Equal([]int{2, 5, 29, 31}) {
				return nil, prov, errs.Forbidden("KEM template overrides CRL distribution")
			}
		}
		if !slices.Contains(leaf.CRLDistributionPoints, distributionPoint) {
			leaf.CRLDistributionPoints = append(leaf.CRLDistributionPoints, distributionPoint)
		}
	}
	if err := a.isAllowedToSignX509Certificate(leaf); err != nil {
		return nil, prov, errs.ForbiddenErr(err,
			"ML-KEM certificate is not allowed")
	}
	if err := a.callAuthorizingWebhooksX509(ctx, prov, webhookCtl,
		model, leaf, nil); err != nil {
		return nil, prov, errs.ForbiddenErr(err,
			"error authorizing ML-KEM certificate")
	}
	selected, ok := prov.(*provisioner.ACME)
	if !ok || !selected.AllowsPoPProfile(string(subject.Profile())) ||
		selected.ValidateKEMPolicy(capability.IsComposite(profile)) != nil {
		return nil, prov, errs.Forbidden("KEM subject is unavailable for this provisioner")
	}
	current, err := a.LoadProvisionerByID(selected.GetID())
	if err != nil || current != selected {
		return nil, prov, errs.Forbidden("KEM provisioner changed before signing")
	}
	if err := a.checkRenderedPolicy(prov, provisioner.IssueX509, leaf); err != nil {
		return nil, prov, err
	}
	decision, err := a.bindKEMDecision(selected, leaf, spki)
	if err != nil {
		return nil, prov, errs.ForbiddenErr(err, "cannot bind KEM issuance")
	}
	if err := reserve(casapi.WithKEMIssuanceDecision(ctx, decision)); err != nil {
		return nil, prov, errs.ForbiddenErr(err,
			"ML-KEM PoP order reservation failed")
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore.Add(signOpts.Backdate))
	response, err := service.CreateKEMCertificate(
		&casapi.CreateKEMCertificateRequest{
			Template: leaf, Subject: subject, Decision: &decision,
			Lifetime: lifetime, Backdate: signOpts.Backdate,
			Provisioner: pInfo,
			Limits: composite.DERLimits{
				MaxBytes: composite.MaxTransportChainDERBytes,
				MaxDepth: 32, MaxElements: 10000,
			},
		})
	if err != nil {
		return nil, prov, errs.Wrap(http.StatusInternalServerError,
			err, "error signing ML-KEM certificate")
	}
	if response == nil || len(response.Certificate.RawDER()) == 0 ||
		len(response.CertificateChain) == 0 {
		return nil, prov, errs.InternalServer("ML-KEM CA response is incomplete")
	}
	issuedDER := response.Certificate.RawDER()
	issued, err := x509.ParseCertificate(issuedDER)
	if err != nil || issued.IsCA || issued.SerialNumber == nil || issued.SerialNumber.String() != decision.Serial ||
		!bytes.Equal(issued.RawSubjectPublicKeyInfo, spki) ||
		issued.KeyUsage != x509.KeyUsageKeyEncipherment ||
		distributionPoint != "" && !slices.Contains(issued.CRLDistributionPoints, distributionPoint) {
		return nil, prov, errs.InternalServer("signed ML-KEM certificate is invalid")
	}
	if err := selected.SignaturePolicy.CheckTemplate(issued); err != nil {
		return nil, prov, errs.InternalServer("signed KEM certificate violates usage policy")
	}
	if err := validateKEMOrderIdentity(template, issued); err != nil {
		return nil, prov, errs.InternalServerErr(err,
			errs.WithMessage("signed ML-KEM certificate changed authorized identity"))
	}
	chain := []*x509.Certificate{issued}
	for _, item := range response.CertificateChain {
		certificate, err := x509.ParseCertificate(item.RawDER())
		if err != nil {
			return nil, prov, errs.InternalServerErr(err,
				errs.WithMessage("invalid ML-KEM issuer chain"))
		}
		chain = append(chain, certificate)
	}
	if err := composite.VerifyKEMChain(chain, a.GetRootCertificates(), time.Now()); err != nil {
		return nil, prov, errs.InternalServerErr(err,
			errs.WithMessage("ML-KEM issuer signature is invalid"))
	}
	if prov != nil {
		prov = wrapProvisioner(prov, nil)
	}
	if err := beforeStore(context.WithoutCancel(ctx), chain); err != nil {
		return nil, prov, errs.Wrap(http.StatusInternalServerError,
			err, "error recording signed ML-KEM certificate")
	}
	if err := a.storeCertificate(prov, chain); err != nil {
		return nil, prov, errs.Wrap(http.StatusInternalServerError,
			err, "error storing ML-KEM certificate")
	}
	store, _ := a.kemRecoveryBackend()
	if store == nil {
		return nil, prov, errs.InternalServer(
			"ML-KEM local authority store changed after signing")
	}
	serial := issued.SerialNumber.String()
	confirmed, err := store.GetCertificate(serial)
	if err != nil || confirmed == nil ||
		!bytes.Equal(confirmed.Raw, issued.Raw) {
		return nil, prov, errs.InternalServer(
			"ML-KEM authority certificate read-back failed")
	}
	data, err := store.GetCertificateData(serial)
	if err != nil || data == nil || data.Provisioner == nil ||
		data.Provisioner.ID != prov.GetID() {
		return nil, prov, errs.InternalServer(
			"ML-KEM authority provenance read-back failed")
	}
	return chain, prov, nil
}
