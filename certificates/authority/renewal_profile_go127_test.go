//go:build go1.27

package authority

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

type renewalRegisterProbe struct {
	db.AuthDB
	certificate *x509.Certificate
	err         error
	storeErr    error
	stores      int
}

func (p *renewalRegisterProbe) GetCertificate(string) (*x509.Certificate, error) {
	return p.certificate, p.err
}

func (p *renewalRegisterProbe) StoreRenewedCertificate(*x509.Certificate, ...*x509.Certificate) error {
	p.stores++
	return p.storeErr
}

func (*renewalRegisterProbe) IsRevoked(string) (bool, error) {
	return false, nil
}

func (*renewalRegisterProbe) GetCertificateData(string) (*db.CertificateData, error) {
	return nil, db.ErrNotImplemented
}

func renewalTestCertificate(t *testing.T, serial int64, subject crypto.Signer,
	issuer *x509.Certificate, issuerKey crypto.Signer,
	modifiers ...provisioner.CertificateModifierFunc) *x509.Certificate {
	t.Helper()
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "example.test"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		DNSNames:              []string{"example.test"},
	}
	for _, modify := range modifiers {
		if err := modify(template, provisioner.SignOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	certificate, err := x509util.CreateCertificate(template, issuer, subject.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestMLDSARenewalProfileGuards(t *testing.T) {
	for _, tc := range []struct {
		profile   string
		algorithm apiv1.SignatureAlgorithm
		wrong     apiv1.SignatureAlgorithm
	}{
		{"ML-DSA-44", apiv1.MLDSA44, apiv1.MLDSA65},
		{"ML-DSA-65", apiv1.MLDSA65, apiv1.MLDSA87},
		{"ML-DSA-87", apiv1.MLDSA87, apiv1.MLDSA44},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			manager := issuerTestManager(t)
			issuerKey, _ := issuerTestKey(t, manager, tc.algorithm)
			issuer := issuerTestCertificate(t, issuerKey)
			oldKey, _ := issuerTestKey(t, manager, tc.algorithm)
			newKey, _ := issuerTestKey(t, manager, tc.algorithm)
			wrongKey, _ := issuerTestKey(t, manager, tc.wrong)
			oldCertificate := renewalTestCertificate(t, 3, oldKey, issuer, issuerKey)
			newCertificate := renewalTestCertificate(t, 4, newKey, issuer, issuerKey)
			register := &renewalRegisterProbe{certificate: oldCertificate}
			a := &Authority{
				intermediateX509Certs: []*x509.Certificate{issuer},
				db:                    register,
			}
			if err := a.validateMLDSARenewalInput(tc.profile, oldCertificate, nil); err != nil {
				t.Fatal(err)
			}
			if err := a.validateMLDSARenewalInput(tc.profile, oldCertificate, newKey.Public()); err != nil {
				t.Fatal(err)
			}
			if err := a.validateMLDSARenewalResult(tc.profile, oldCertificate,
				newCertificate, []*x509.Certificate{issuer}, newKey.Public()); err != nil {
				t.Fatal(err)
			}
			for name, key := range map[string]crypto.PublicKey{
				"wrong parameter set": wrongKey.Public(),
				"unchanged key":       oldKey.Public(),
			} {
				t.Run(name, func(t *testing.T) {
					if err := a.validateMLDSARenewalInput(tc.profile, oldCertificate, key); err == nil {
						t.Fatal("incompatible rekey was accepted")
					}
				})
			}
			if err := a.validateMLDSARenewalInput(tc.profile, nil, nil); err == nil {
				t.Fatal("missing old certificate was accepted")
			}
			register.certificate = newCertificate
			if err := a.validateMLDSARenewalInput(tc.profile, oldCertificate, nil); err == nil {
				t.Fatal("unregistered old certificate was accepted")
			}
			register.certificate = oldCertificate
			register.err = errors.New("injected database failure")
			if err := a.validateMLDSARenewalInput(tc.profile, oldCertificate, nil); err == nil ||
				err.Error() != "issuance register is unavailable" {
				t.Fatalf("database failure was not closed with a safe error: %v", err)
			}
			register.err = nil
			for name, certificate := range map[string]*x509.Certificate{
				"old serial": oldCertificate,
				"wrong key":  renewalTestCertificate(t, 5, wrongKey, issuer, issuerKey),
			} {
				t.Run(name, func(t *testing.T) {
					if err := a.validateMLDSARenewalResult(tc.profile, oldCertificate,
						certificate, []*x509.Certificate{issuer}, newKey.Public()); err == nil {
						t.Fatal("invalid CAS response was accepted")
					}
				})
			}
			if err := a.validateMLDSARenewalResult(tc.profile, oldCertificate,
				newCertificate, []*x509.Certificate{issuer}, oldKey.Public()); err == nil {
				t.Fatal("CAS response used a different subject key")
			}
			if err := a.validateMLDSARenewalResult(tc.profile, oldCertificate,
				newCertificate, nil, newKey.Public()); err == nil {
				t.Fatal("CAS response omitted the issuer chain")
			}
			changedNames := *newCertificate
			changedNames.DNSNames = []string{"other.example.test"}
			if err := a.validateMLDSARenewalResult(tc.profile, oldCertificate,
				&changedNames, []*x509.Certificate{issuer}, newKey.Public()); err == nil {
				t.Fatal("CAS response changed the subject names")
			}
			changedExtension := *newCertificate
			changedExtension.Extensions = append([]pkix.Extension{}, newCertificate.Extensions...)
			changedExtension.Extensions = append(changedExtension.Extensions, pkix.Extension{
				Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{1},
			})
			if err := a.validateMLDSARenewalResult(tc.profile, oldCertificate,
				&changedExtension, []*x509.Certificate{issuer}, newKey.Public()); err == nil {
				t.Fatal("CAS response changed signed extensions")
			}
			changedValidity := *newCertificate
			changedValidity.NotAfter = changedValidity.NotBefore
			if err := a.validateMLDSARenewalResult(tc.profile, oldCertificate,
				&changedValidity, []*x509.Certificate{issuer}, newKey.Public()); err == nil {
				t.Fatal("CAS response has invalid validity")
			}
			var profileError *capability.Error
			if err := a.validateMLDSARenewalInput(tc.profile, oldCertificate,
				wrongKey.Public()); !errors.As(err, &profileError) ||
				profileError.Code != capability.InvalidProfileCode {
				t.Fatalf("wrong parameter set did not produce a stable refusal: %v", err)
			}
		})
	}
}
