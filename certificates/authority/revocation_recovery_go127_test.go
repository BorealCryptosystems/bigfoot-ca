//go:build go1.27

package authority

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/smallstep/nosql/database"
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
			var revoked []db.RevokedCertificateInfo
			var storedCRL *db.CertificateRevocationListInfo
			failStore := true
			registered := false
			register := &db.MockAuthDB{
				MGetCertificate: func(string) (*x509.Certificate, error) {
					if !registered {
						return nil, database.ErrNotFound
					}
					return leaf, nil
				},
				MGetCertificateData: func(string) (*db.CertificateData, error) {
					return nil, database.ErrNotFound
				},
				MRevoke: func(info *db.RevokedCertificateInfo) error {
					revoked = append(revoked, *info)
					return nil
				},
				MGetCRL: func() (*db.CertificateRevocationListInfo, error) {
					if storedCRL == nil {
						return nil, database.ErrNotFound
					}
					return storedCRL, nil
				},
				MGetRevokedCertificates: func() (*[]db.RevokedCertificateInfo, error) {
					return &revoked, nil
				},
				MStoreCRL: func(info *db.CertificateRevocationListInfo) error {
					if failStore {
						return errors.New("injected CRL storage failure")
					}
					storedCRL = info
					return nil
				},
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
			}); err == nil || len(revoked) != 0 {
				t.Fatal("unregistered ML-DSA certificate reached revocation storage")
			}
			registered = true
			if err := a.Revoke(ctx, &RevokeOptions{
				Serial: leaf.SerialNumber.String(), Crt: leaf, MTLS: true,
			}); err == nil || len(revoked) != 0 {
				t.Fatal("unverified mTLS certificate reached revocation storage")
			}
			if err := a.Revoke(ctx, &RevokeOptions{
				Serial: leaf.SerialNumber.String(), Crt: leaf, MTLS: true,
				VerifiedChains: [][]*x509.Certificate{{issuer}},
			}); err == nil || len(revoked) != 0 {
				t.Fatal("mismatched TLS chain reached revocation storage")
			}
			if err := a.Revoke(ctx, &RevokeOptions{
				Serial: "99", Crt: leaf, MTLS: true, VerifiedChains: verified,
			}); err == nil || len(revoked) != 0 {
				t.Fatal("mismatched ML-DSA serial reached revocation storage")
			}
			err := a.Revoke(ctx, &RevokeOptions{
				Serial:         leaf.SerialNumber.String(),
				Crt:            leaf,
				MTLS:           true,
				VerifiedChains: verified,
				PassiveOnly:    true,
			})
			if err == nil || len(revoked) != 1 || storedCRL != nil {
				t.Fatalf("CRL failure did not leave one committed revocation: error=%v, count=%d",
					err, len(revoked))
			}
			failStore = false
			if err := a.GenerateCertificateRevocationList(); err != nil {
				t.Fatal(err)
			}
			if storedCRL == nil {
				t.Fatal("CRL was not stored after recovery")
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
			revoked = nil
			if err := a.Revoke(ctx, &RevokeOptions{
				Serial: leaf.SerialNumber.String(), Crt: leaf, MTLS: true,
				VerifiedChains: verified, PassiveOnly: true,
			}); err != nil || len(revoked) != 1 {
				t.Fatalf("verified old-issuer certificate could not be revoked: %v", err)
			}
		})
	}
}
