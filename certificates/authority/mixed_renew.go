// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func compositeRenewTemplate(oldMetadata *x509.Certificate, newKey crypto.PublicKey, replacement *casapi.X509Request) x509.Certificate {
	template := *oldMetadata
	template.Raw = nil
	template.SerialNumber = nil
	template.NotBefore = time.Time{}
	template.NotAfter = time.Time{}
	template.AuthorityKeyId = nil
	template.PublicKey = newKey
	template.ExtraExtensions = nil
	if replacement != nil {
		template.SubjectKeyId = nil
	}
	for _, extension := range oldMetadata.Extensions {
		if extension.Id.Equal(oidAuthorityKeyIdentifier) ||
			replacement != nil && extension.Id.Equal(oidSubjectKeyIdentifier) {
			continue
		}
		template.ExtraExtensions = append(template.ExtraExtensions, extension)
	}

	template.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	return template
}

func preservesRenewalIdentity(oldMetadata, newMetadata *x509.Certificate) bool {
	return newMetadata.SerialNumber != nil && newMetadata.SerialNumber.Sign() > 0 && !(newMetadata.SerialNumber.Cmp(oldMetadata.SerialNumber) == 0 ||
		!bytes.Equal(newMetadata.RawSubject, oldMetadata.RawSubject) ||
		newMetadata.NotAfter.Sub(newMetadata.NotBefore) != oldMetadata.NotAfter.Sub(oldMetadata.NotBefore) ||
		!reflect.DeepEqual(newMetadata.DNSNames, oldMetadata.DNSNames) ||
		!reflect.DeepEqual(newMetadata.EmailAddresses, oldMetadata.EmailAddresses) ||
		!reflect.DeepEqual(newMetadata.IPAddresses, oldMetadata.IPAddresses) ||
		!reflect.DeepEqual(newMetadata.URIs, oldMetadata.URIs) ||
		!sameRenewalExtensions(oldMetadata.Extensions, newMetadata.Extensions))
}

// Called after the old holder's one-use proof, including the replacement
// request digest where applicable. Bind the proof to an exact local issuance.
func (a *Authority) renewMixedSignature(ctx context.Context, oldValue casapi.X509Certificate, replacement *casapi.X509Request) ([]casapi.X509Certificate, provisioner.Interface, error) {
	if a.UsesIssuerRuntime() {
		return nil, nil, ErrRevisionRequired
	}
	if a == nil || a.mtcRole || a.retiredIssuer != nil || a.config == nil || a.config.RAOperations != nil || a.config.AuthorityConfig == nil || len(a.intermediateX509Certs) == 0 || a.intermediateX509Certs[0] == nil || a.constraintsEngine == nil {
		return nil, nil, errs.Forbidden("mixed renewal is unavailable")
	}
	issuer := a.intermediateX509Certs[0].Raw
	old, err := oldValue.Mixed()
	if err != nil || old.IsCA || old.SerialNumber == nil || old.KeyUsage&x509.KeyUsageDigitalSignature == 0 || composite.CheckMixedIssuer(old.Raw, issuer, issuerDERLimits) != nil {
		return nil, nil, errs.Unauthorized("invalid mixed renewal certificate")
	}
	reader, ok := a.db.(interface {
		GetCertificate(string) (*x509.Certificate, error)
	})
	if !ok {
		return nil, nil, errs.InternalServer("renewal storage unavailable")
	}
	stored, err := reader.GetCertificate(old.SerialNumber.String())
	if err != nil || stored == nil || !bytes.Equal(stored.Raw, old.Raw) {
		return nil, nil, errs.Unauthorized("unknown renewal certificate")
	}
	prov, err := a.authorizeRenew(ctx, old)
	if err != nil {
		return nil, prov, err
	}
	name, _ := a.CompositeX509Profile()
	subject, err := provisioner.SignatureSubjectName(old.PublicKey)
	if err != nil || validateRenewalProvisionerProfile(name, prov) != nil || !a.permitsSignatureSubject(prov, name, subject) {
		return nil, prov, errs.Forbidden("renewal profile is not authorized")
	}
	key := old.PublicKey
	spki := old.RawSubjectPublicKeyInfo
	if replacement != nil {
		csr, err := replacement.SignatureProjection()
		if err != nil || !bytes.Equal(csr.RawSubject, old.RawSubject) || bytes.Equal(csr.RawSubjectPublicKeyInfo, spki) {
			return nil, prov, errs.BadRequest("invalid replacement proof or identity")
		}
		if err := provisioner.ValidateSignatureReplacement(old.PublicKey, csr.PublicKey); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "invalid signature key replacement")
		}
		key = csr.PublicKey
		spki = csr.RawSubjectPublicKeyInfo
	}
	backdate := a.config.AuthorityConfig.Backdate.Duration
	lifetime := old.NotAfter.Sub(old.NotBefore) - backdate
	template := compositeRenewTemplate(old, key, replacement)
	if lifetime <= 0 || a.constraintsEngine.ValidateCertificate(&template) != nil {
		return nil, prov, errs.Forbidden("invalid renewal template")
	}
	svc, ok := a.x509CAService.(casapi.CompositeCertificateAuthorityService)
	if !ok || ctx.Err() != nil || !a.currentSigningPath() || !a.permitsSignatureSubject(prov, name, subject) {
		return nil, prov, errs.Forbidden("mixed renewal unavailable")
	}
	if err := a.checkRenderedPolicy(prov, renewalOperation(replacement != nil), &template); err != nil {
		return nil, prov, err
	}
	result, err := svc.RenewCompositeCertificate(&casapi.RenewCompositeCertificateRequest{
		Template: &template, OldCertificate: oldValue, OldIssuerDER: issuer, NewCSR: replacement,
		Limits: issuerDERLimits, Lifetime: lifetime, Backdate: backdate,
	})
	if err != nil || result == nil || len(result.CertificateChain) != len(a.intermediateX509Certs) {
		return nil, prov, errs.InternalServer("mixed renewal failed")
	}
	if !a.matchesIssuerPath(result.CertificateChain) {
		return nil, prov, errs.InternalServer("mixed renewal path changed")
	}
	leaf, err := result.Certificate.Mixed()
	if err != nil || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) || !preservesRenewalIdentity(old, leaf) || composite.CheckMixedIssuer(leaf.Raw, issuer, issuerDERLimits) != nil {
		return nil, prov, errs.InternalServer("invalid mixed renewal response")
	}
	if err := checkSignedUsages(prov, result.Certificate.RawDER()); err != nil {
		return nil, prov, err
	}
	chain := append([]casapi.X509Certificate{result.Certificate}, result.CertificateChain...)
	if err := checkCompositeTransportChain(chain); err != nil {
		return nil, prov, errs.InternalServerErr(err)
	}
	if err := a.storeMixedChain(prov, chain); err != nil {
		return nil, prov, errs.InternalServerErr(err)
	}
	return chain, prov, nil
}
