//go:build go1.27

package authority

import (
	"context"
	"crypto/x509"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
)

func TestMLDSARevocationPersistsAfterCRLStoreFailure(t *testing.T) {
	for _, tc := range []struct {
		profile   string
		algorithm kmsapi.SignatureAlgorithm
	}{
		{"ML-DSA-44", kmsapi.MLDSA44},
		{"ML-DSA-65", kmsapi.MLDSA65},
		{"ML-DSA-87", kmsapi.MLDSA87},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			manager := issuerTestManager(t)
			issuerKey, _ := issuerTestKey(t, manager, tc.algorithm)
			issuer := issuerTestCertificate(t, issuerKey)
			leafKey, _ := issuerTestKey(t, manager, tc.algorithm)
			leaf := renewalTestCertificate(t, 38, leafKey, issuer, issuerKey)
			openStore := func(path string) *db.DB {
				t.Helper()
				opened, err := db.New(&db.Config{
					Type: "bbolt", DataSource: path,
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = opened.Shutdown() })
				return opened.(*db.DB)
			}
			storePath := filepath.Join(t.TempDir(), "revocation.db")
			register := openStore(storePath)
			revocationCount := func() int {
				t.Helper()
				revoked, err := register.GetRevokedCertificates()
				if err != nil {
					t.Fatal(err)
				}
				return len(*revoked)
			}
			service := &softcas.SoftCAS{
				CertificateChain: []*x509.Certificate{issuer},
				Signer:           issuerKey,
			}
			a := testAuthority(t, WithDatabase(register), WithX509CAService(service))
			a.intermediateX509Certs = []*x509.Certificate{issuer}
			a.config.AuthorityConfig.X509Profile = tc.profile
			a.config.CRL = &config.CRLConfig{
				Enabled:          true,
				GenerateOnRevoke: true,
				CacheDuration:    &provisioner.Duration{Duration: time.Hour},
			}
			ctx := provisioner.NewContextWithMethod(context.Background(), provisioner.RevokeMethod)
			verified := [][]*x509.Certificate{{leaf, issuer}}
			if err := a.Revoke(ctx, &RevokeOptions{
				Serial: leaf.SerialNumber.String(), Crt: leaf, MTLS: true,
				VerifiedChains: verified,
			}); err == nil || revocationCount() != 0 {
				t.Fatal("unregistered ML-DSA certificate reached revocation storage")
			}
			if err := register.StoreCertificate(leaf); err != nil {
				t.Fatal(err)
			}
			if err := a.Revoke(ctx, &RevokeOptions{
				Serial: leaf.SerialNumber.String(), Crt: leaf, MTLS: true,
			}); err == nil || revocationCount() != 0 {
				t.Fatal("unverified mTLS certificate reached revocation storage")
			}
			if err := a.Revoke(ctx, &RevokeOptions{
				Serial: leaf.SerialNumber.String(), Crt: leaf, MTLS: true,
				VerifiedChains: [][]*x509.Certificate{{issuer}},
			}); err == nil || revocationCount() != 0 {
				t.Fatal("mismatched TLS chain reached revocation storage")
			}
			if err := a.Revoke(ctx, &RevokeOptions{
				Serial: "99", Crt: leaf, MTLS: true, VerifiedChains: verified,
			}); err == nil || revocationCount() != 0 {
				t.Fatal("mismatched ML-DSA serial reached revocation storage")
			}
			err := a.revokeWithCRL(ctx, &RevokeOptions{
				Serial:         leaf.SerialNumber.String(),
				Crt:            leaf,
				MTLS:           true,
				VerifiedChains: verified,
				PassiveOnly:    true,
			}, func() error {
				if err := register.Shutdown(); err != nil {
					return err
				}
				return register.StoreCRL(&db.CertificateRevocationListInfo{Number: 1})
			})
			register = openStore(storePath)
			a.db = register
			if err == nil || revocationCount() != 1 {
				t.Fatalf("CRL failure did not leave one committed revocation: error=%v, count=%d",
					err, revocationCount())
			}
			if _, err := register.GetCRL(); err == nil {
				t.Fatal("failed CRL write published a CRL")
			}
			if err := a.GenerateCertificateRevocationList(); err != nil {
				t.Fatal(err)
			}
			storedCRL, err := register.GetCRL()
			if err != nil {
				t.Fatal(err)
			}
			crl, err := x509.ParseRevocationList(storedCRL.DER)
			if err != nil || crl.CheckSignatureFrom(issuer) != nil ||
				len(crl.RevokedCertificateEntries) != 1 ||
				crl.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
				t.Fatalf("recovered ML-DSA CRL is invalid: %v", err)
			}
			newIssuerKey, _ := issuerTestKey(t, manager, tc.algorithm)
			newIssuer := issuerTestCertificate(t, newIssuerKey)
			a.intermediateX509Certs = []*x509.Certificate{newIssuer}
			a.config.CRL.Enabled = false
			register = openStore(filepath.Join(t.TempDir(), "old-issuer.db"))
			if err := register.StoreCertificate(leaf); err != nil {
				t.Fatal(err)
			}
			a.db = register
			if err := a.Revoke(ctx, &RevokeOptions{
				Serial: leaf.SerialNumber.String(), Crt: leaf, MTLS: true,
				VerifiedChains: verified, PassiveOnly: true,
			}); err != nil || revocationCount() != 1 {
				t.Fatalf("verified old-issuer certificate could not be revoked: %v", err)
			}
		})
	}
}
