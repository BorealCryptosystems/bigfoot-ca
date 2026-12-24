//go:build go1.27

package authority

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

type issuanceMeterProbe struct {
	Meter
	provisioner provisioner.Interface
}

func (m *issuanceMeterProbe) X509Signed(_ []*x509.Certificate, prov provisioner.Interface, _ error) {
	m.provisioner = prov
}

type failingIssuerSigner struct {
	crypto.Signer
}

func (failingIssuerSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("injected signing failure")
}

type claimedJWKProvisioner struct {
	provisioner.Interface
}

func (claimedJWKProvisioner) GetType() provisioner.Type {
	return provisioner.TypeJWK
}

func TestMLDSAAuthorityIssuesVerifiedChain(t *testing.T) {
	for _, tc := range []struct {
		profile   string
		algorithm apiv1.SignatureAlgorithm
	}{
		{"ML-DSA-44", apiv1.MLDSA44},
		{"ML-DSA-65", apiv1.MLDSA65},
		{"ML-DSA-87", apiv1.MLDSA87},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			manager := issuerTestManager(t)
			rootKey, _ := issuerTestKey(t, manager, tc.algorithm)
			root := issuerTestCertificate(t, rootKey)
			intermediateKey, intermediateKeyPath := issuerTestKey(t, manager, tc.algorithm)
			now := time.Now()
			intermediateTemplate := &x509.Certificate{
				SerialNumber:          big.NewInt(2),
				Subject:               pkix.Name{CommonName: "intermediate"},
				NotBefore:             now.Add(-time.Minute),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				MaxPathLenZero:        true,
			}
			intermediate, err := x509util.CreateCertificate(
				intermediateTemplate, root, intermediateKey.Public(), rootKey,
			)
			if err != nil {
				t.Fatal(err)
			}
			rootPath := filepath.Join(t.TempDir(), "root.crt")
			issuerPath := filepath.Join(t.TempDir(), "intermediate.crt")
			for _, item := range []struct {
				path string
				cert *x509.Certificate
			}{
				{rootPath, root},
				{issuerPath, intermediate},
			} {
				data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: item.cert.Raw})
				if err := os.WriteFile(item.path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &config.Config{
				SkipValidation:   true,
				CommonName:       "localhost",
				DNSNames:         []string{"localhost"},
				Root:             []string{rootPath},
				IntermediateCert: issuerPath,
				IntermediateKey:  intermediateKeyPath,
				AuthorityConfig:  &config.AuthConfig{X509Profile: tc.profile},
			}
			a, err := NewEmbedded(WithConfig(cfg))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(a.CloseForReload)
			meter := &issuanceMeterProbe{Meter: noopMeter{}}
			a.meter = meter
			leafKey, _ := issuerTestKey(t, manager, tc.algorithm)
			csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "example.test"},
				DNSNames: []string{"example.test"},
			}, leafKey)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatal(err)
			}
			validity := provisioner.CertificateModifierFunc(func(cert *x509.Certificate, _ provisioner.SignOptions) error {
				cert.NotBefore = now.Add(-time.Minute)
				cert.NotAfter = now.Add(30 * time.Minute)
				return nil
			})
			jwk := registerSigningJWK(t, a)
			var nilJWK *provisioner.JWK
			chain, err := a.SignWithContext(context.Background(), csr, provisioner.SignOptions{}, jwk, validity)
			if err != nil {
				t.Fatal(err)
			}
			if len(chain) != 2 || chain[0].SignatureAlgorithm.String() != tc.profile {
				t.Fatalf("invalid issued chain: length %d", len(chain))
			}
			roots := x509.NewCertPool()
			roots.AddCert(root)
			intermediates := x509.NewCertPool()
			intermediates.AddCert(intermediate)
			if _, err := chain[0].Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: intermediates, DNSName: "example.test",
			}); err != nil {
				t.Fatalf("issued chain did not verify: %v; leaf=%s..%s issuer=%s..%s root=%s..%s",
					err, chain[0].NotBefore, chain[0].NotAfter,
					intermediate.NotBefore, intermediate.NotAfter,
					root.NotBefore, root.NotAfter)
			}
			testMLDSAAllowedSubjects(t, a, tc.profile, validity, intermediate)
			if tc.profile == "ML-DSA-44" {
				t.Run("mixed-policy-examples", func(t *testing.T) {
					testMixedPolicyExamples(t, a, intermediate)
				})
			}
			t.Run("service-account", func(t *testing.T) {
				testMLDSAServiceAccount(t, a, csr, intermediate)
			})
			for _, extra := range [][]provisioner.SignOption{
				{validity},
				{&provisioner.ACME{Name: "test-acme"}, validity},
				{&provisioner.ACME{Name: "test-acme"}, jwk, validity},
				{jwk, &provisioner.ACME{Name: "test-acme"}, validity},
				{&provisioner.OIDC{Name: "test-oidc"}, validity},
				{nilJWK, validity},
				{claimedJWKProvisioner{}, validity},
				{&provisioner.Uninitialized{Interface: jwk, Reason: errors.New("disabled")}, validity},
			} {
				if rejected, err := a.SignWithContext(context.Background(), csr,
					provisioner.SignOptions{}, extra...); err == nil || len(rejected) != 0 {
					t.Fatalf("unqualified provisioner issued a certificate: %v", err)
				} else {
					var capabilityError *capability.Error
					if !errors.As(err, &capabilityError) ||
						capabilityError.Code != capability.NotIntegratedCode {
						t.Fatalf("unqualified provisioner failed outside the profile guard: %v", err)
					}
					if meter.provisioner != nil {
						t.Fatal("rejected provisioner was passed to the issuance meter")
					}
				}
			}
			service, ok := a.x509CAService.(*softcas.SoftCAS)
			if !ok {
				t.Fatal("the CA did not initialize the real software CAS")
			}
			func() {
				originalSigner := service.Signer
				service.Signer = failingIssuerSigner{Signer: originalSigner}
				defer func() { service.Signer = originalSigner }()
				if rejected, err := a.SignWithContext(context.Background(), csr,
					provisioner.SignOptions{}, jwk, validity); err == nil ||
					!strings.Contains(err.Error(), "injected signing failure") || len(rejected) != 0 {
					t.Fatalf("signer failure returned a partial certificate: %v", err)
				}
			}()
			if renewed, err := a.RenewContext(context.Background(), chain[0], nil); err == nil || len(renewed) != 0 {
				t.Fatalf("ML-DSA renewal succeeded without an issuance register: %v", err)
			}
			identity, err := a.GetTLSCertificate()
			if err != nil {
				t.Fatal(err)
			}
			if identity.Leaf == nil || identity.Leaf.SignatureAlgorithm.String() != tc.profile {
				t.Fatal("server identity does not follow the ML-DSA profile")
			}
			serverWire, clientWire := net.Pipe()
			server := tls.Server(serverWire, &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{*identity},
			})
			client := tls.Client(clientWire, &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    roots,
				ServerName: "localhost",
			})
			t.Cleanup(func() {
				_ = server.Close()
				_ = client.Close()
			})
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			serverResult := make(chan error, 1)
			go func() { serverResult <- server.HandshakeContext(ctx) }()
			clientErr := client.HandshakeContext(ctx)
			serverErr := <-serverResult
			if clientErr != nil || serverErr != nil {
				t.Fatalf("TLS 1.3 handshake: client=%v server=%v", clientErr, serverErr)
			}
			state := client.ConnectionState()
			if state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 ||
				state.PeerCertificates[0].SignatureAlgorithm.String() != tc.profile {
				t.Fatalf("unexpected TLS peer certificate or version: %x", state.Version)
			}
			otherAlgorithm := apiv1.MLDSA44
			if tc.algorithm == otherAlgorithm {
				otherAlgorithm = apiv1.MLDSA65
			}
			otherKey, _ := issuerTestKey(t, manager, otherAlgorithm)
			if rekeyed, err := a.RenewContext(context.Background(), chain[0], otherKey.Public()); err == nil || len(rekeyed) != 0 {
				t.Fatalf("ML-DSA rekey accepted the wrong parameter set: %v", err)
			}
			otherCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				DNSNames: []string{"example.test"},
			}, otherKey)
			if err != nil {
				t.Fatal(err)
			}
			otherCSR, err := x509.ParseCertificateRequest(otherCSRDER)
			if err != nil {
				t.Fatal(err)
			}
			if rejected, err := a.SignWithContext(context.Background(), otherCSR,
				provisioner.SignOptions{}, jwk, validity); err == nil || len(rejected) != 0 {
				t.Fatalf("wrong CSR parameter set was issued: %v", err)
			}
		})
	}
}
