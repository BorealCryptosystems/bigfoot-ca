//go:build go1.27

package authority

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
)

type renewalCASProbe struct {
	cas.CertificateAuthorityService
	response *casapi.RenewCertificateResponse
	err      error
	override bool
	calls    int
}

func (p *renewalCASProbe) RenewCertificate(req *casapi.RenewCertificateRequest) (
	*casapi.RenewCertificateResponse, error) {
	p.calls++
	if p.override {
		return p.response, p.err
	}
	return p.CertificateAuthorityService.RenewCertificate(req)
}

func TestMLDSARenewContextTransitions(t *testing.T) {
	manager := issuerTestManager(t)
	issuerKey, _ := issuerTestKey(t, manager, kmsapi.MLDSA44)
	issuer := issuerTestCertificate(t, issuerKey)
	oldKey, _ := issuerTestKey(t, manager, kmsapi.MLDSA44)
	a := testAuthority(t)
	a.config.AuthorityConfig.X509Profile = "ML-DSA-44"
	a.intermediateX509Certs = []*x509.Certificate{issuer}
	a.adminDB = nil
	keyID := a.config.AuthorityConfig.Provisioners[0].(*provisioner.JWK).Key.KeyID
	oldCert := renewalTestCertificate(t, 101, oldKey, issuer, issuerKey,
		withProvisionerOID("Max", keyID))
	register := &renewalRegisterProbe{certificate: oldCert}
	a.db = register
	service := &renewalCASProbe{CertificateAuthorityService: &softcas.SoftCAS{
		CertificateChain: []*x509.Certificate{issuer},
		Signer:           issuerKey,
	}}
	a.x509CAService = service
	reset := func() {
		register.certificate = oldCert
		register.err = nil
		register.storeErr = nil
		register.stores = 0
		service.response = nil
		service.err = nil
		service.override = false
		service.calls = 0
	}
	renew := func(cert *x509.Certificate) ([]*x509.Certificate, error) {
		chain, _, err := a.renewContext(context.Background(), cert, nil)
		return chain, err
	}
	t.Run("signed and stored", func(t *testing.T) {
		reset()
		chain, err := renew(oldCert)
		if err != nil || len(chain) < 2 || service.calls != 1 || register.stores != 1 ||
			chain[0].CheckSignatureFrom(issuer) != nil {
			t.Fatalf("valid renewal did not traverse CAS and DB: %v", err)
		}
	})
	t.Run("DB failure after signing", func(t *testing.T) {
		reset()
		register.storeErr = errors.New("injected DB write failure")
		chain, err := renew(oldCert)
		if err == nil || chain != nil || service.calls != 1 || register.stores != 1 {
			t.Fatalf("signed certificate escaped failed DB write: %v", err)
		}
	})
	t.Run("CAS failure", func(t *testing.T) {
		reset()
		service.override = true
		service.err = errors.New("injected CAS failure")
		chain, err := renew(oldCert)
		if err == nil || chain != nil || service.calls != 1 || register.stores != 0 {
			t.Fatalf("CAS failure reached storage or caller: %v", err)
		}
	})
	t.Run("CAS nil response", func(t *testing.T) {
		reset()
		service.override = true
		chain, err := renew(oldCert)
		if err == nil || chain != nil || service.calls != 1 || register.stores != 0 {
			t.Fatalf("nil CAS response reached storage or caller: %v", err)
		}
	})
	t.Run("CAS invalid response", func(t *testing.T) {
		reset()
		service.override = true
		service.response = &casapi.RenewCertificateResponse{
			Certificate:      oldCert,
			CertificateChain: []*x509.Certificate{issuer},
		}
		chain, err := renew(oldCert)
		if err == nil || chain != nil || service.calls != 1 || register.stores != 0 {
			t.Fatalf("invalid CAS response reached storage or caller: %v", err)
		}
	})
	t.Run("non JWK provisioner", func(t *testing.T) {
		reset()
		unowned := renewalTestCertificate(t, 102, oldKey, issuer, issuerKey)
		register.certificate = unowned
		chain, err := renew(unowned)
		if err == nil || chain != nil || service.calls != 0 || register.stores != 0 {
			t.Fatalf("unowned provisioner reached CAS: %v", err)
		}
	})
	t.Run("renewal disabled", func(t *testing.T) {
		reset()
		disabled := renewalTestCertificate(t, 103, oldKey, issuer, issuerKey,
			withProvisionerOID("dev", keyID))
		register.certificate = disabled
		chain, err := renew(disabled)
		if err == nil || chain != nil || service.calls != 0 || register.stores != 0 {
			t.Fatalf("disabled renewal reached CAS: %v", err)
		}
	})
	t.Run("real DB missing record", func(t *testing.T) {
		reset()
		realDB, err := db.New(&db.Config{
			Type:       "bbolt",
			DataSource: filepath.Join(t.TempDir(), "missing.db"),
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = realDB.Shutdown() })
		a.db = realDB
		chain, err := renew(oldCert)
		var profileErr *capability.Error
		if chain != nil || !errors.As(err, &profileErr) ||
			profileErr.StatusCode() != http.StatusUnprocessableEntity ||
			service.calls != 0 {
			t.Fatalf("missing DB record was not refused before CAS: %v", err)
		}
		a.db = register
	})
}
