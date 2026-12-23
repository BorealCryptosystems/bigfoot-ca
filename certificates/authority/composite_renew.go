package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// RenewCompositeWithToken uses one signed old-key proof for renewal or rekey.
// A replacement CSR must itself prove possession of both new key components.
func (a *Authority) RenewCompositeWithToken(
	ctx context.Context,
	token string,
	replacement *casapi.X509Request,
) ([]casapi.X509Certificate, error) {
	if a.retiredIssuer != nil {
		return nil, errs.Forbidden("issuer retired")
	}
	if a.mtcRole {
		return nil, errs.Forbidden("classical renewal is unavailable in an MTC authority")
	}
	old, err := a.authorizeCompositeRenewToken(ctx, token, replacement)
	if err != nil {
		return nil, err
	}
	chain, prov, err := a.renewComposite(ctx, old, replacement)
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
	if replacement == nil {
		a.meter.X509Renewed(projected, prov, err)
	} else {
		a.meter.X509Rekeyed(projected, prov, err)
	}
	return chain, err
}

func (a *Authority) renewComposite(
	ctx context.Context,
	oldValue casapi.X509Certificate,
	replacement *casapi.X509Request,
) ([]casapi.X509Certificate, provisioner.Interface, error) {
	if a.retiredIssuer != nil {
		return nil, nil, errs.Forbidden("issuer retired")
	}
	old, err := oldValue.Composite()
	if err != nil {
		return nil, nil, errs.BadRequest("invalid old composite certificate")
	}
	name, selected := a.CompositeX509Profile()
	profile, profileErr := composite.ProfileFromName(name)
	if !selected || profileErr != nil || old.Profile() != profile {
		return nil, nil, errs.BadRequest("old composite certificate profile is invalid")
	}
	oldMetadata, err := x509.ParseCertificate(old.RawDER())
	if err != nil {
		return nil, nil, errs.BadRequest("old composite certificate metadata is invalid")
	}
	oldMetadata.PublicKey = old.SubjectPublicKey()
	prov, err := a.authorizeRenew(ctx, oldMetadata)
	if err != nil {
		return nil, prov, err
	}
	if err := validateRenewalProvisionerProfile(name, prov); err != nil {
		return nil, prov, err
	}
	if !a.permitsCompositeSubject(prov, profile, old.SubjectPublicKey().Profile()) {
		return nil, prov, errs.Forbidden("composite subject profile is not authorized")
	}
	store, ok := a.db.(db.CompositeCertificateStorer)
	if !ok {
		return nil, prov, errs.InternalServer("composite renewal database is unavailable")
	}
	var newKey *composite.PublicKey
	if replacement != nil {
		request, err := replacement.Composite()
		if err != nil || request.Profile() != old.SubjectPublicKey().Profile() {
			return nil, prov, errs.BadRequest("invalid composite replacement CSR")
		}
		newKey = request.SubjectPublicKey()
		if !newKey.Replaces(old.SubjectPublicKey()) {
			return nil, prov, errs.BadRequest("both composite replacement key components must change")
		}
	} else {
		newKey = old.SubjectPublicKey()
	}
	backdate := a.config.AuthorityConfig.Backdate.Duration
	lifetime := oldMetadata.NotAfter.Sub(oldMetadata.NotBefore) - backdate
	if lifetime <= 0 {
		return nil, prov, errs.BadRequest("old composite certificate duration is invalid")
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
		return nil, prov, errs.InternalServer("composite issuer name constraints are unavailable")
	}
	if err := a.constraintsEngine.ValidateCertificate(&template); err != nil {
		return nil, prov, errs.ForbiddenErr(err, "composite renewal violates name constraints")
	}
	service, ok := a.x509CAService.(casapi.CompositeCertificateAuthorityService)
	if !ok {
		return nil, prov, errs.InternalServer("composite renewal CAS is unavailable")
	}
	if !a.permitsCompositeSubject(prov, profile, newKey.Profile()) {
		return nil, prov, errs.Forbidden("composite provisioner has changed")
	}
	response, err := service.RenewCompositeCertificate(&casapi.RenewCompositeCertificateRequest{
		Template: &template, OldCertificate: oldValue, NewCSR: replacement,
		Lifetime: lifetime, Backdate: backdate,
	})
	if err != nil || response == nil || len(response.CertificateChain) == 0 {
		return nil, prov, errs.InternalServer("composite renewal CAS failed")
	}
	issued, err := response.Certificate.Composite()
	if err != nil || issued.Profile() != profile || issued.SubjectPublicKey().Profile() != newKey.Profile() ||
		!bytes.Equal(issued.SubjectPublicKey().Bytes(), newKey.Bytes()) {
		return nil, prov, errs.InternalServer("renewed composite certificate is invalid")
	}
	issuer, err := response.CertificateChain[0].Composite()
	if err != nil || len(a.intermediateX509Certs) == 0 ||
		!bytes.Equal(issuer.RawDER(), a.intermediateX509Certs[0].Raw) ||
		!bytes.Equal(issued.IssuerDER(), issuer.SubjectDER()) ||
		issued.VerifySignature(issuer.SubjectPublicKey()) != nil {
		return nil, prov, errs.InternalServer("renewed composite issuer is invalid")
	}
	newMetadata, err := x509.ParseCertificate(issued.RawDER())
	if err != nil || newMetadata.SerialNumber.Cmp(oldMetadata.SerialNumber) == 0 ||
		!bytes.Equal(newMetadata.RawSubject, oldMetadata.RawSubject) ||
		newMetadata.NotAfter.Sub(newMetadata.NotBefore) != oldMetadata.NotAfter.Sub(oldMetadata.NotBefore) ||
		!reflect.DeepEqual(newMetadata.DNSNames, oldMetadata.DNSNames) ||
		!reflect.DeepEqual(newMetadata.EmailAddresses, oldMetadata.EmailAddresses) ||
		!reflect.DeepEqual(newMetadata.IPAddresses, oldMetadata.IPAddresses) ||
		!reflect.DeepEqual(newMetadata.URIs, oldMetadata.URIs) ||
		!sameRenewalExtensions(oldMetadata.Extensions, newMetadata.Extensions) {
		return nil, prov, errs.InternalServer("renewed composite attributes changed")
	}
	chain := append([]casapi.X509Certificate{response.Certificate}, response.CertificateChain...)
	if err := checkCompositeTransportChain(chain); err != nil {
		return nil, prov, errs.InternalServerErr(err)
	}
	parsed := make([]*composite.Certificate, 0, len(chain))
	for _, item := range chain {
		certificate, err := item.Composite()
		if err != nil {
			return nil, prov, errs.InternalServer("composite renewal chain is invalid")
		}
		parsed = append(parsed, certificate)
	}
	if err := store.StoreRenewedCompositeCertificate(old, parsed...); err != nil {
		return nil, prov, errs.InternalServerErr(err)
	}
	return chain, prov, nil
}
