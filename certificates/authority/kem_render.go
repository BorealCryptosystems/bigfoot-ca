// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"crypto/x509"
	"slices"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// renderKEM applies the same templates, names, usages, provisioner and webhook
// checks to both issuer-bound and single-issuer PoP requests. The unsigned
// metadata request never substitutes for the order's possession proof.
func (a *Authority) renderKEM(ctx context.Context, subject *mlkem.PublicKey,
	template *x509.Certificate, signOpts provisioner.SignOptions, route *nativeRoute,
	issue func(*x509.Certificate, *provisioner.ACME, *casapi.ProvisionerInfo, provisioner.SignOptions) ([]*x509.Certificate, error),
	extraOpts ...provisioner.SignOption,
) ([]*x509.Certificate, provisioner.Interface, error) {
	if a == nil || a.config == nil || a.config.AuthorityConfig == nil ||
		ctx == nil || ctx.Err() != nil || subject == nil || template == nil || issue == nil {
		return nil, nil, errs.BadRequest("invalid ML-KEM signing context")
	}
	if a.UsesIssuerRuntime() != (route != nil) {
		return nil, nil, ErrRevisionRequired
	}
	if a.retiredIssuer != nil || a.mtcRole {
		return nil, nil, errs.Forbidden("issuer unavailable for KEM issuance")
	}
	spki, err := mlkem.MarshalSPKI(subject)
	if err != nil {
		return nil, nil, errs.BadRequestErr(err, "invalid ML-KEM subject key")
	}
	profile := a.config.AuthorityConfig.X509Profile
	if route != nil {
		profile = route.profile
	}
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
	if route != nil {
		if err := route.distributionPoint(leaf); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "invalid KEM revocation scope")
		}
	} else if a.config.CRL.IsEnabled() {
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
	if err := a.checkRenderedProfile(profile, prov, provisioner.IssueX509, leaf, route != nil); err != nil {
		return nil, prov, err
	}
	chain, err := issue(leaf, selected, pInfo, signOpts)
	return chain, prov, err
}
