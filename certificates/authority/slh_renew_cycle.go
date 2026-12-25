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
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func (a *Authority) renewSLH(ctx context.Context,
	oldValue casapi.X509Certificate, replacement *casapi.X509Request,
	oldIssuerDER []byte,
) ([]casapi.X509Certificate, provisioner.Interface, error) {
	if a.UsesIssuerRuntime() {
		return nil, nil, ErrRevisionRequired
	}
	old, err := oldValue.SLH()
	if err != nil {
		return nil, nil, errs.BadRequest("invalid old SLH certificate")
	}
	name, selected := a.slhCycleIssuerProfile()
	if !selected {
		return nil, nil, errs.BadRequest("SLH issuer profile is not selected")
	}
	oldMetadata, err := old.Metadata()
	if err != nil || oldMetadata.SerialNumber == nil {
		return nil, nil, errs.BadRequest("old SLH certificate metadata is invalid")
	}
	if len(a.intermediateX509Certs) == 0 || a.intermediateX509Certs[0] == nil {
		return nil, nil, errs.InternalServer("SLH issuer is unavailable")
	}
	issuerDER := a.intermediateX509Certs[0].Raw
	prov, err := a.authorizeRenew(ctx, oldMetadata)
	if err != nil {
		return nil, prov, err
	}
	if err := validateRenewalProvisionerProfile(name, prov); err != nil {
		return nil, prov, err
	}
	if !a.activeSLHHolder(name, prov) {
		return nil, prov, errs.Forbidden("SLH renewal requires a current holder provisioner")
	}
	if a.slhProofReplay != nil {
		if _, ok := a.db.(interface {
			StoreRenewedCertificateWithProvisioner(provisioner.Interface,
				...*x509.Certificate) error
		}); !ok {
			return nil, prov, errs.InternalServer("SLH proof renewal register is unavailable")
		}
	} else {
		if _, ok := a.db.(interface {
			StoreRenewedCertificate(*x509.Certificate, ...*x509.Certificate) error
		}); !ok {
			return nil, prov, errs.InternalServer("SLH renewal register is unavailable")
		}
	}
	newSPKI := old.SubjectPublicKeyInfoDER()
	var newKey crypto.PublicKey
	if replacement != nil {
		if slhRequest, parseErr := replacement.SLH(); parseErr == nil {
			metadata, metadataErr := slhRequest.Metadata()
			if metadataErr != nil {
				return nil, prov, errs.BadRequest("invalid SLH replacement CSR")
			}
			newKey = slhRequest.PublicKey()
			newSPKI = metadata.RawSubjectPublicKeyInfo
		} else if classicRequest, parseErr := replacement.Classic(); parseErr == nil {
			newKey = classicRequest.PublicKey
			newSPKI = classicRequest.RawSubjectPublicKeyInfo
		} else {
			return nil, prov, errs.BadRequest("invalid SLH replacement CSR")
		}
		if newKey == nil || len(newSPKI) == 0 ||
			bytes.Equal(newSPKI, old.SubjectPublicKeyInfoDER()) {
			return nil, prov, errs.BadRequest("SLH replacement key is unchanged or invalid")
		}
	} else {
		newKey, err = old.SubjectPublicKey()
		if err != nil || newKey == nil {
			return nil, prov, errs.BadRequest("old SLH subject key is invalid")
		}
	}
	if replacement != nil {
		previous, err := old.SubjectPublicKey()
		if err != nil || provisioner.ValidateSignatureReplacement(previous, newKey) != nil {
			return nil, prov, errs.Forbidden("invalid signature key replacement")
		}
	}
	if hasSubjectPolicy(prov) {
		if err := a.authorizeSignatureSubject(name, newKey, prov); err != nil {
			return nil, prov, errs.ForbiddenErr(err, "renewal subject profile is not authorized")
		}
	}
	backdate := a.config.AuthorityConfig.Backdate.Duration
	lifetime := oldMetadata.NotAfter.Sub(oldMetadata.NotBefore) - backdate
	if lifetime <= 0 {
		return nil, prov, errs.BadRequest("old SLH certificate duration is invalid")
	}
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
	if a.constraintsEngine == nil {
		return nil, prov, errs.InternalServer("SLH issuer name constraints are unavailable")
	}
	if err := a.constraintsEngine.ValidateCertificate(&template); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "SLH renewal violates name constraints")
	}
	service, ok := a.x509CAService.(casapi.SLHCertificateAuthorityService)
	if !ok {
		return nil, prov, errs.InternalServer("SLH renewal CAS is unavailable")
	}
	if !a.activeSLHHolder(name, prov) {
		return nil, prov, errs.Forbidden("SLH renewal provisioner changed")
	}
	if err := a.checkRenderedPolicy(prov, renewalOperation(replacement != nil), &template); err != nil {
		return nil, prov, err
	}
	response, err := service.RenewSLHCertificate(&casapi.RenewSLHCertificateRequest{
		Template:       &template,
		OldCertificate: oldValue,
		OldIssuerDER:   oldIssuerDER,
		NewCSR:         replacement,
		Lifetime:       lifetime,
		Backdate:       backdate,
	})
	if err != nil || response == nil || len(response.CertificateChain) == 0 {
		return nil, prov, errs.InternalServer("SLH renewal CAS failed")
	}
	if !bytes.Equal(response.CertificateChain[0].RawDER(), issuerDER) ||
		len(response.Certificate.RawDER()) == 0 {
		return nil, prov, errs.InternalServer("renewed SLH issuer is invalid")
	}
	newMetadata, err := verifySLHRenewedCertificate(response.Certificate,
		issuerDER, newSPKI, newKey)
	if err != nil {
		return nil, prov, errs.InternalServerErr(err)
	}
	if err != nil || newMetadata.SerialNumber == nil ||
		newMetadata.SerialNumber.Cmp(oldMetadata.SerialNumber) == 0 ||
		!bytes.Equal(newMetadata.RawSubject, oldMetadata.RawSubject) ||
		newMetadata.NotAfter.Sub(newMetadata.NotBefore) != oldMetadata.NotAfter.Sub(oldMetadata.NotBefore) ||
		!reflect.DeepEqual(newMetadata.DNSNames, oldMetadata.DNSNames) ||
		!reflect.DeepEqual(newMetadata.EmailAddresses, oldMetadata.EmailAddresses) ||
		!reflect.DeepEqual(newMetadata.IPAddresses, oldMetadata.IPAddresses) ||
		!reflect.DeepEqual(newMetadata.URIs, oldMetadata.URIs) ||
		!sameRenewalExtensions(oldMetadata.Extensions, newMetadata.Extensions) {
		return nil, prov, errs.InternalServer("renewed SLH attributes changed")
	}
	if err := checkSignedUsages(prov, response.Certificate.RawDER()); err != nil {
		return nil, prov, err
	}
	chain := append([]casapi.X509Certificate{response.Certificate},
		response.CertificateChain...)
	projected, err := projectSLHChain(chain)
	if err != nil {
		return nil, prov, errs.InternalServer("renewed SLH chain is invalid")
	}
	if a.slhProofReplay != nil {
		store := a.db.(interface {
			StoreRenewedCertificateWithProvisioner(provisioner.Interface,
				...*x509.Certificate) error
		})
		err = store.StoreRenewedCertificateWithProvisioner(prov, projected...)
	} else {
		err = a.storeRenewedCertificate(oldMetadata, projected)
	}
	if err != nil {
		return nil, prov, errs.InternalServerErr(err)
	}
	return chain, prov, nil
}

func verifySLHRenewedCertificate(value casapi.X509Certificate,
	issuerDER, expectedSPKI []byte, expectedKey crypto.PublicKey,
) (*x509.Certificate, error) {
	if issued, err := value.SLH(); err == nil {
		if !bytes.Equal(issued.SubjectPublicKeyInfoDER(), expectedSPKI) ||
			!matchesSLHCurrentIssuer(issued, issuerDER) {
			return nil, errs.InternalServer("renewed SLH subject or issuer is invalid")
		}
		return issued.Metadata()
	}
	if _, isSLH := expectedKey.(*slhdsa.PublicKey); isSLH {
		return nil, errs.InternalServer("renewed SLH certificate variant is invalid")
	}
	issued, err := value.Classic()
	if err != nil || !bytes.Equal(issued.RawSubjectPublicKeyInfo, expectedSPKI) {
		return nil, errs.InternalServer("renewed classical subject key is invalid")
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil || issuer.PublicKey == nil ||
		!bytes.Equal(issued.RawIssuer, issuer.RawSubject) ||
		issued.CheckSignatureFrom(issuer) != nil {
		return nil, errs.InternalServer("renewed classical issuer is invalid")
	}
	return issued, nil
}

func matchesSLHCurrentIssuer(leaf *composite.SLHCertificate,
	issuerDER []byte,
) bool {
	if leaf == nil || len(issuerDER) == 0 {
		return false
	}
	if issuer, err := composite.ParseSLHCertificate(issuerDER, issuerDERLimits); err == nil {
		return leaf.VerifySignature(issuer) == nil
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil || issuer.PublicKey == nil {
		return false
	}
	parsed, err := x509.ParseCertificate(leaf.RawDER())
	return err == nil && parsed.CheckSignatureFrom(issuer) == nil
}
