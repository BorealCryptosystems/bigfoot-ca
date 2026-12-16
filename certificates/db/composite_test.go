package db

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

func TestCompositeCertificatePersistence(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			store, err := New(&Config{
				Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "step.db"),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Shutdown()
			database := store.(*DB)
			issuerKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			issuerPublic, err := issuerKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			rootDER, err := composite.CreateCertificate(&x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: "composite root"},
				NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, nil, issuerPublic, issuerKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := composite.ParseCertificate(rootDER, limits)
			if err != nil {
				t.Fatal(err)
			}
			subjectKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			subjectPublic, err := subjectKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			leafTemplate := func(serial int64) *x509.Certificate {
				return &x509.Certificate{
					SerialNumber: big.NewInt(serial),
					Subject:      pkix.Name{CommonName: "issued.example.invalid"},
					NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
					KeyUsage: x509.KeyUsageDigitalSignature,
				}
			}
			leafDER, err := composite.CreateCertificateFromIssuer(leafTemplate(2), root, subjectPublic, issuerKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := composite.ParseCertificate(leafDER, limits)
			if err != nil {
				t.Fatal(err)
			}
			if err := database.StoreCompositeCertificateChain(nil, leaf, root); err != nil {
				t.Fatal(err)
			}
			loaded, err := database.GetCompositeCertificate("2", profile, limits)
			if err != nil || !bytes.Equal(loaded.RawDER(), leafDER) {
				t.Fatalf("composite DER round trip: %v", err)
			}
			otherProfile := composite.MLDSA44Ed25519
			if profile == otherProfile {
				otherProfile = composite.MLDSA65P256
			}
			if _, err := database.GetCompositeCertificate("2", otherProfile, limits); err == nil {
				t.Fatal("wrong stored profile admitted")
			}
			if _, err := database.GetCompositeCertificate("3", profile, limits); err == nil {
				t.Fatal("missing certificate admitted")
			}
			newDER, err := composite.CreateCertificateFromIssuer(leafTemplate(3), root, subjectPublic, issuerKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			newCertificate, err := composite.ParseCertificate(newDER, limits)
			if err != nil {
				t.Fatal(err)
			}
			if err := database.StoreRenewedCompositeCertificate(leaf, newCertificate, root); err != nil {
				t.Fatal(err)
			}
			renewed, err := database.GetCompositeCertificate("3", profile, limits)
			if err != nil || !bytes.Equal(renewed.RawDER(), newDER) {
				t.Fatalf("renewed DER round trip: %v", err)
			}
			if _, err := database.GetCertificateData("3"); err != nil {
				t.Fatalf("provisioner data not carried to renewal: %v", err)
			}
			if err := database.Revoke(&RevokedCertificateInfo{Serial: "2"}); err != nil {
				t.Fatal(err)
			}
			revoked, err := database.IsRevoked("2")
			if err != nil || !revoked {
				t.Fatalf("existing revocation table did not apply: %v", err)
			}
			if err := database.StoreCompositeCertificateChain(nil); err == nil {
				t.Fatal("missing composite chain accepted")
			}
		})
	}
}
