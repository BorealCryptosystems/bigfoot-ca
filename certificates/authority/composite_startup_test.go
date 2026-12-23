package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestCompositeAuthorityStartupFromConfiguration(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite authority requires Go 1.27")
	}
	for _, profile := range composite.Profiles() {
		if !profile.Available() {
			continue
		}
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			folder := t.TempDir()
			passwordBytes := make([]byte, 32)
			if _, err := rand.Read(passwordBytes); err != nil {
				t.Fatal(err)
			}
			defer clear(passwordBytes)
			password := base64.RawStdEncoding.EncodeToString(passwordBytes)
			issuerKeyPath := filepath.Join(folder, "issuer.key")
			spki, err := localkey.CreateEncrypted(issuerKeyPath, profile, []byte(password))
			if err != nil {
				t.Fatal(err)
			}
			issuerKey, err := localkey.OpenEncrypted(issuerKeyPath, profile, spki, []byte(password))
			if err != nil {
				t.Fatal(err)
			}
			rootDER, err := issuerKey.CreateCertificate(&x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "composite root"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(48 * time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, nil, issuerKey.PublicKey(), issuerDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			issuerCertPath := filepath.Join(folder, "issuer.crt")
			if err := os.WriteFile(issuerCertPath, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: rootDER,
			}), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadServiceTLSRoot(issuerCertPath); err == nil {
				t.Fatal("composite issuer accepted as service TLS trust anchor")
			}
			servicePublic, servicePrivate, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			serviceDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ca.example.invalid"},
				DNSNames:  []string{"ca.example.invalid"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			}, &x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ca.example.invalid"},
				DNSNames:  []string{"ca.example.invalid"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			}, servicePublic, servicePrivate)
			if err != nil {
				t.Fatal(err)
			}
			serviceCertPath := filepath.Join(folder, "service.crt")
			serviceKeyPath := filepath.Join(folder, "service.key")
			if err := os.WriteFile(serviceCertPath, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: serviceDER,
			}), 0600); err != nil {
				t.Fatal(err)
			}
			privateDER, err := x509.MarshalPKCS8PrivateKey(servicePrivate)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(privateDER)
			encrypted, err := pemutil.EncryptPKCS8PrivateKey(
				rand.Reader, privateDER, []byte(password), x509.PEMCipherAES256,
			)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(serviceKeyPath, pem.EncodeToMemory(encrypted), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadServiceTLSCertificate(&config.ServiceTLSConfig{
				Cert: issuerCertPath,
				Key:  issuerKeyPath,
				Root: serviceCertPath,
			}, []byte(password)); err == nil || err.Error() != "service TLS key cannot be opened" {
				t.Fatalf("composite issuer key refusal: %v", err)
			}
			if _, err := loadServiceTLSCertificate(&config.ServiceTLSConfig{
				Cert: issuerCertPath,
				Key:  serviceKeyPath,
				Root: serviceCertPath,
			}, []byte(password)); err == nil || strings.Contains(err.Error(), "service TLS key cannot be opened") {
				t.Fatalf("composite certificate refusal with valid classical key: %v", err)
			}
			cfg := &config.Config{
				Root:             []string{issuerCertPath},
				IntermediateCert: issuerCertPath, IntermediateKey: issuerKeyPath,
				Address:         "127.0.0.1:0",
				ACMEAddress:     "127.0.0.1:0",
				ACMEPublicURL:   "https://ca.example.invalid:8443",
				DNSNames:        []string{"ca.example.invalid"},
				Password:        password,
				AuthorityConfig: &config.AuthConfig{X509Profile: name},
				ServiceTLS: &config.ServiceTLSConfig{
					Cert: serviceCertPath, Key: serviceKeyPath, Root: serviceCertPath,
				},
				DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(folder, "ca.db")},
			}
			cfg.Init()
			configurationPath := filepath.Join(folder, "ca.json")
			if err := cfg.Save(configurationPath); err != nil {
				t.Fatal(err)
			}
			loaded, err := config.LoadConfiguration(configurationPath)
			if err != nil {
				t.Fatalf("composite ca.json load: %v", err)
			}
			a, err := New(loaded)
			if err != nil {
				t.Fatalf("composite authority startup: %v", err)
			}
			t.Cleanup(func() {
				if a != nil {
					_ = a.Shutdown()
				}
			})
			if got, ok := a.CompositeX509Profile(); !ok || got != name {
				t.Fatalf("active profile: %q, %v", got, ok)
			}
			identity, err := a.GetTLSCertificate()
			if err != nil || identity.Leaf.PublicKeyAlgorithm != x509.Ed25519 ||
				bytes.Equal(identity.Leaf.Raw, rootDER) {
				t.Fatalf("service TLS identity was not separate: %v", err)
			}
			parent, err := composite.ParseCertificate(rootDER, issuerDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			subject, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := subject.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "outgoing.example"},
				CRLDistributionPoints: []string{"https://ca.example.invalid/crl"},
				DNSNames:              []string{"outgoing.example"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
			der, err := issuerKey.CreateCertificateFromIssuer(template, parent, pub, issuerDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := composite.ParseCertificate(der, issuerDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			initial := a.db.(*db.DB)
			if err := initial.StoreCompositeCertificateChain(nil, leaf); err != nil {
				t.Fatal(err)
			}
			if err := initial.StoreCompositeCertificateChain(nil, leaf); err == nil {
				t.Fatal("serial reused")
			}
			loaded.CRL = &config.CRLConfig{Enabled: true, GenerateOnRevoke: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}, IDPurl: "https://ca.example.invalid/crl"}
			if err := a.GenerateCertificateRevocationList(); err != nil {
				t.Fatal(err)
			}
			first, err := initial.GetCRL()
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Shutdown(); err != nil {
				t.Fatal(err)
			}
			a = nil
			loaded.AuthorityConfig.RevocationOnlyIssuerSHA256 = strings.Repeat("a", 64)
			if invalid, err := New(loaded); err == nil {
				_ = invalid.Shutdown()
				t.Fatal("wrong retirement identity accepted")
			}
			digest := sha256.Sum256(rootDER)
			loaded.AuthorityConfig.RevocationOnlyIssuerSHA256 = hex.EncodeToString(digest[:])
			loaded.CRL.IDPurl = "https://wrong.example/crl"
			if invalid, err := New(loaded); err == nil {
				_ = invalid.Shutdown()
				t.Fatal("foreign CRL location accepted")
			}
			loaded.CRL.IDPurl = "https://ca.example.invalid/crl"
			a, err = New(loaded)
			if err != nil {
				t.Fatal(err)
			}
			signer := a.x509CAService.(*softcas.SoftCAS).CompositeSigner
			if _, ok := signer.(composite.CompositeCertificateSigner); ok {
				t.Fatal("retired key exposed for raw signing")
			}
			if _, err := signer.CreateCertificateFromIssuer(template, parent, pub, issuerDERLimits); err == nil {
				t.Fatal("retired key issued a certificate")
			}
			if _, err := a.RenewCompositeWithToken(t.Context(), "", nil); err == nil {
				t.Fatal("retired authority renewed certificate")
			}
			if err := a.Revoke(t.Context(), &RevokeOptions{Serial: "4", ACME: true, PassiveOnly: true}); err == nil {
				t.Fatal("foreign serial accepted")
			}
			target, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Revoke(t.Context(), &RevokeOptions{Serial: "3", Crt: target, ACME: true, PassiveOnly: true}); err != nil {
				t.Fatal(err)
			}
			retiredStore := a.db.(*db.DB)
			current, err := retiredStore.GetCRL()
			if err != nil || current.Number <= first.Number {
				t.Fatalf("missing CRL progression: %v", err)
			}
			list, err := composite.ParseRevocationList(current.DER, issuerDERLimits)
			if err != nil || list.VerifySignature(parent.SubjectPublicKey()) != nil {
				t.Fatal("retired CRL signature invalid")
			}
			meta, err := list.Metadata()
			if err != nil || len(meta.RevokedCertificateEntries) != 1 || meta.RevokedCertificateEntries[0].SerialNumber.Cmp(template.SerialNumber) != 0 || !meta.NextUpdate.After(time.Now()) {
				t.Fatalf("wrong revocation or validity: %v", err)
			}
			if err := a.verifyRetiringCRL(retiredStore, a.retiredIssuer); err != nil {
				t.Fatalf("published revocation not recoverable: %v", err)
			}
			for _, change := range []string{"missing", "reason", "time", "serial", "duplicate"} {
				bad := *meta
				bad.RevokedCertificateEntries = append([]x509.RevocationListEntry(nil), meta.RevokedCertificateEntries...)
				entry := &bad.RevokedCertificateEntries[0]
				switch change {
				case "missing":
					bad.RevokedCertificateEntries = nil
				case "reason":
					entry.ReasonCode++
				case "time":
					entry.RevocationTime = entry.RevocationTime.Add(time.Second)
				case "serial":
					entry.SerialNumber = big.NewInt(100)
				case "duplicate":
					bad.RevokedCertificateEntries = append(bad.RevokedCertificateEntries, *entry)
				}
				if retiredCRLMatches(current.DER, a.retiredIssuer, &bad) {
					t.Fatalf("retired CRL accepted changed snapshot: %s", change)
				}
				if change != "missing" && retiredStore.CheckPublishedRevocations(bad.RevokedCertificateEntries) == nil {
					t.Fatalf("accepted inconsistent prior publication: %s", change)
				}
			}
			if err := retiredStore.StoreCRL(first); err == nil {
				t.Fatal("stale CRL replaced a newer CRL")
			}
			if err := a.Shutdown(); err != nil {
				t.Fatal(err)
			}
			a = nil
			loaded.AuthorityConfig.RevocationOnlyIssuerSHA256 = ""
			if active, err := New(loaded); err == nil {
				_ = active.Shutdown()
				t.Fatal("removing the pin reactivated the retired issuer")
			}
		})
	}
}
