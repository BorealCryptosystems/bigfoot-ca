package authority

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"reflect"
	"time"

	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

// validateMLDSARegisteredCertificate binds the presented certificate to its
// persisted DER. The caller must establish possession and issuer trust.
func (a *Authority) validateMLDSARegisteredCertificate(profile string,
	oldCert *x509.Certificate) error {
	if !capability.IsMLDSA(profile) {
		return nil
	}
	invalid := func() error {
		return &capability.Error{
			Code:   capability.InvalidProfileCode,
			Reason: "certificate does not match X.509 profile or issuance register",
		}
	}
	if oldCert == nil || oldCert.SerialNumber == nil || len(oldCert.Raw) == 0 ||
		oldCert.SignatureAlgorithm.String() != profile {
		return invalid()
	}
	if _, err := provisioner.SignatureSubjectName(oldCert.PublicKey); err != nil {
		return invalid()
	}
	subjectDER, err := x509.MarshalPKIXPublicKey(oldCert.PublicKey)
	if err != nil || !bytes.Equal(subjectDER, oldCert.RawSubjectPublicKeyInfo) {
		return invalid()
	}
	if a.db == nil {
		return errors.New("issuance register is unavailable")
	}
	stored, err := a.db.GetCertificate(oldCert.SerialNumber.String())
	if err != nil {
		if nosql.IsErrNotFound(err) {
			return invalid()
		}
		return errors.New("issuance register is unavailable")
	}
	if stored == nil || !bytes.Equal(stored.Raw, oldCert.Raw) {
		return invalid()
	}
	return nil
}

// validateMLDSARecordedCertificate additionally limits renewal to the
// current issuer; revocation can use a previously verified issuer chain.
func (a *Authority) validateMLDSARecordedCertificate(profile string,
	oldCert *x509.Certificate) error {
	if err := a.validateMLDSARegisteredCertificate(profile, oldCert); err != nil {
		return err
	}
	if !capability.IsMLDSA(profile) {
		return nil
	}
	if len(a.intermediateX509Certs) == 0 || a.intermediateX509Certs[0] == nil ||
		!bytes.Equal(oldCert.RawIssuer, a.intermediateX509Certs[0].RawSubject) ||
		oldCert.CheckSignatureFrom(a.intermediateX509Certs[0]) != nil {
		return &capability.Error{
			Code:   capability.InvalidProfileCode,
			Reason: "certificate does not match current X.509 issuer",
		}
	}
	return nil
}

// validateMLDSARenewalInput also requires a writable issuance register and a
// distinct replacement key of the same subject profile when rekeying.
func (a *Authority) validateMLDSARenewalInput(profile string,
	oldCert *x509.Certificate, replacement crypto.PublicKey) error {
	if !capability.IsMLDSA(profile) {
		return nil
	}
	if err := a.validateMLDSARecordedCertificate(profile, oldCert); err != nil {
		return err
	}
	if _, ok := a.db.(interface {
		StoreRenewedCertificate(*x509.Certificate, ...*x509.Certificate) error
	}); !ok {
		return errors.New("renewal issuance register is unavailable")
	}
	if replacement == nil {
		return nil
	}
	oldProfile, err := provisioner.SignatureSubjectName(oldCert.PublicKey)
	newProfile, newErr := provisioner.SignatureSubjectName(replacement)
	if err != nil || newErr != nil || oldProfile != newProfile ||
		matchesSignedSubjectKey(replacement, oldCert.RawSubjectPublicKeyInfo) {
		return &capability.Error{
			Code:   capability.InvalidProfileCode,
			Reason: "renewal certificate or key does not match X.509 profile",
		}
	}
	return nil
}

// validateMLDSARenewalResult checks the newly signed certificate before its
// insertion into the issuance register or delivery to the caller.
func (a *Authority) validateMLDSARenewalResult(profile string,
	oldCert, certificate *x509.Certificate, issuerChain []*x509.Certificate,
	requestedKey crypto.PublicKey) error {
	if !capability.IsMLDSA(profile) {
		return nil
	}
	invalid := &capability.Error{
		Code:   capability.InvalidProfileCode,
		Reason: "renewed certificate does not match X.509 profile",
	}
	if oldCert == nil || oldCert.SerialNumber == nil || certificate == nil ||
		certificate.SerialNumber == nil || certificate.SerialNumber.Sign() <= 0 ||
		certificate.SerialNumber.Cmp(oldCert.SerialNumber) == 0 ||
		certificate.NotBefore.After(time.Now()) ||
		!certificate.NotAfter.After(time.Now()) ||
		certificate.NotAfter.Sub(certificate.NotBefore) != oldCert.NotAfter.Sub(oldCert.NotBefore) ||
		certificate.SignatureAlgorithm.String() != profile ||
		!bytes.Equal(certificate.RawSubject, oldCert.RawSubject) ||
		certificate.KeyUsage != oldCert.KeyUsage || certificate.IsCA != oldCert.IsCA ||
		certificate.BasicConstraintsValid != oldCert.BasicConstraintsValid ||
		certificate.MaxPathLen != oldCert.MaxPathLen ||
		certificate.MaxPathLenZero != oldCert.MaxPathLenZero ||
		!reflect.DeepEqual(certificate.ExtKeyUsage, oldCert.ExtKeyUsage) ||
		!reflect.DeepEqual(certificate.UnknownExtKeyUsage, oldCert.UnknownExtKeyUsage) ||
		!reflect.DeepEqual(certificate.DNSNames, oldCert.DNSNames) ||
		!reflect.DeepEqual(certificate.EmailAddresses, oldCert.EmailAddresses) ||
		!reflect.DeepEqual(certificate.IPAddresses, oldCert.IPAddresses) ||
		!reflect.DeepEqual(certificate.URIs, oldCert.URIs) ||
		!reflect.DeepEqual(certificate.PolicyIdentifiers, oldCert.PolicyIdentifiers) ||
		!sameRenewalExtensions(oldCert.Extensions, certificate.Extensions) ||
		len(a.intermediateX509Certs) == 0 || a.intermediateX509Certs[0] == nil ||
		len(issuerChain) == 0 || issuerChain[0] == nil ||
		!bytes.Equal(issuerChain[0].Raw, a.intermediateX509Certs[0].Raw) {
		return invalid
	}
	if !bytes.Equal(certificate.RawIssuer, a.intermediateX509Certs[0].RawSubject) {
		return invalid
	}
	if !matchesSignedSubjectKey(requestedKey, certificate.RawSubjectPublicKeyInfo) ||
		!matchesSignedSubjectKey(certificate.PublicKey, certificate.RawSubjectPublicKeyInfo) ||
		certificate.CheckSignatureFrom(a.intermediateX509Certs[0]) != nil {
		return invalid
	}
	return nil
}

// sameRenewalExtensions ignores only the two key identifiers that can change
// when the issuer or subject key changes. All other signed extensions remain.
func sameRenewalExtensions(oldExtensions, newExtensions []pkix.Extension) bool {
	withoutKeyIDs := func(extensions []pkix.Extension) []pkix.Extension {
		result := make([]pkix.Extension, 0, len(extensions))
		for _, extension := range extensions {
			if extension.Id.Equal(oidAuthorityKeyIdentifier) ||
				extension.Id.Equal(oidSubjectKeyIdentifier) {
				continue
			}
			result = append(result, extension)
		}
		return result
	}
	oldFiltered := withoutKeyIDs(oldExtensions)
	newFiltered := withoutKeyIDs(newExtensions)
	if len(oldFiltered) != len(newFiltered) {
		return false
	}
	matched := make([]bool, len(newFiltered))
	for _, oldExtension := range oldFiltered {
		found := false
		for index, newExtension := range newFiltered {
			if !matched[index] && oldExtension.Id.Equal(newExtension.Id) &&
				oldExtension.Critical == newExtension.Critical &&
				bytes.Equal(oldExtension.Value, newExtension.Value) {
				matched[index] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
