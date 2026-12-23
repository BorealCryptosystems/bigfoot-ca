package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/go-chi/chi/v5"
	gojose "github.com/go-jose/go-jose/v4"
)

type compositeHTTPTokenSigner struct {
	key *composite.PrivateKey
	alg gojose.SignatureAlgorithm
}

type compositeHTTPRenewClaims struct {
	jose.Claims
	Operation string `json:"operation"`
	CSRHash   string `json:"csr_sha256,omitempty"`
}

type compositeHTTPSpaces struct{}

func (compositeHTTPSpaces) Read(data []byte) (int, error) {
	for i := range data {
		data[i] = ' '
	}
	return len(data), nil
}

func (s compositeHTTPTokenSigner) Public() *gojose.JSONWebKey { return nil }
func (s compositeHTTPTokenSigner) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{s.alg}
}
func (s compositeHTTPTokenSigner) SignPayload(payload []byte, alg gojose.SignatureAlgorithm) ([]byte, error) {
	if alg != s.alg {
		return nil, errors.New("wrong composite test token algorithm")
	}
	return s.key.Sign(payload, nil)
}

func TestCompositeHTTPSignRenewRekeyRevoke(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite HTTP cycle requires Go 1.27")
	}
	for _, suite := range compositeHTTPProfiles() {
		profile := suite.issuer
		name, _ := profile.Name()
		subjectName, _ := suite.subject.Name()
		t.Run(name+"/subject-"+subjectName, func(t *testing.T) {
			folder := t.TempDir()
			passwordBytes := make([]byte, 32)
			if _, err := rand.Read(passwordBytes); err != nil {
				t.Fatal(err)
			}
			defer clear(passwordBytes)
			password := base64.RawStdEncoding.EncodeToString(passwordBytes)
			limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
			issuerKeyPath := filepath.Join(folder, "issuer.key")
			spki, err := localkey.CreateEncrypted(issuerKeyPath, profile, []byte(password))
			if err != nil {
				t.Fatal(err)
			}
			issuerKey, err := localkey.OpenEncrypted(issuerKeyPath, profile, spki, []byte(password))
			if err != nil {
				t.Fatal(err)
			}
			rootKey, err := composite.Generate(suite.root)
			if err != nil {
				t.Fatal(err)
			}
			rootPublic, err := rootKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			rootDER, err := composite.CreateCertificate(&x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "composite root"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(48 * time.Hour),
				IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, nil, rootPublic, rootKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			rootCert, err := composite.ParseCertificate(rootDER, limits)
			if err != nil {
				t.Fatal(err)
			}
			issuerDER, err := composite.CreateCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "composite issuer"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
				IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, rootCert, issuerKey.PublicKey(), rootKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			rootCertPath := filepath.Join(folder, "root.crt")
			issuerCertPath := filepath.Join(folder, "issuer.crt")
			if err := os.WriteFile(rootCertPath, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: rootDER,
			}), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(issuerCertPath, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: issuerDER,
			}), 0600); err != nil {
				t.Fatal(err)
			}
			servicePublic, servicePrivate, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			serviceTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ca.example.invalid"},
				DNSNames:  []string{"ca.example.invalid"},
				NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			}
			serviceDER, err := x509.CreateCertificate(
				rand.Reader, serviceTemplate, serviceTemplate, servicePublic, servicePrivate,
			)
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
			jwkPublic, jwkPrivate, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			compositeRequestLimit := int64(32 << 10)
			cfg := &config.Config{
				Root:             []string{rootCertPath},
				IntermediateCert: issuerCertPath, IntermediateKey: issuerKeyPath,
				Address: "127.0.0.1:0", ACMEAddress: "127.0.0.1:0",
				ACMEPublicURL: "https://ca.example.invalid",
				DNSNames:      []string{"ca.example.invalid"},
				Password:      password,
				AuthorityConfig: &config.AuthConfig{
					X509Profile:                name,
					CompositeRequestLimitBytes: &compositeRequestLimit,
					Provisioners: provisioner.List{&provisioner.JWK{
						SignaturePolicy: suite.policy(),
						Type:            "JWK", Name: "test", Key: &jose.JSONWebKey{
							Key: jwkPublic, KeyID: "test", Algorithm: string(jose.EdDSA), Use: "sig",
						},
					}},
				},
				ServiceTLS: &config.ServiceTLSConfig{
					Cert: serviceCertPath, Key: serviceKeyPath, Root: serviceCertPath,
				},
				DB: &db.Config{Type: "bbolt", DataSource: filepath.Join(folder, "ca.db")},
				CRL: &config.CRLConfig{
					Enabled: true, GenerateOnRevoke: true,
					CacheDuration: &provisioner.Duration{Duration: time.Hour},
					IDPurl:        "https://ca.example.invalid/1.0/crl",
				},
			}
			logFormat := os.Getenv("BIGFOOT_CA_LOG_FORMAT")
			if logFormat != "" {
				cfg.Logger, err = json.Marshal(map[string]string{"format": logFormat})
				if err != nil {
					t.Fatal(err)
				}
			}
			cfg.Init()
			binary := os.Getenv("BIGFOOT_CA_BIN")
			if binary == "" {
				t.Log("composite HTTP mode=httptest")
			} else {
				image, err := os.Open(binary)
				if err != nil {
					t.Fatal(err)
				}
				digest := sha256.New()
				if _, err := io.Copy(digest, image); err != nil {
					image.Close()
					t.Fatal(err)
				}
				if err := image.Close(); err != nil {
					t.Fatal(err)
				}
				t.Logf("composite HTTP mode=step-ca binary-sha256=%x", digest.Sum(nil))
			}
			if binary != "" {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				cfg.Address = listener.Addr().String()
				cfg.CRL.IDPurl = "https://" + cfg.Address + "/1.0/crl"
				if err := listener.Close(); err != nil {
					t.Fatal(err)
				}
			}
			configurationPath := filepath.Join(folder, "ca.json")
			if err := cfg.Save(configurationPath); err != nil {
				t.Fatal(err)
			}
			loaded, err := config.LoadConfiguration(configurationPath)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			serviceCertificate, err := x509.ParseCertificate(serviceDER)
			if err != nil {
				t.Fatal(err)
			}
			roots.AddCert(serviceCertificate)
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs: roots, ServerName: "ca.example.invalid",
			}}}
			var serverURL string
			var a *authority.Authority
			var stopAuthority func() error
			var stopBinary func()
			var binaryLog bytes.Buffer
			if binary == "" {
				a, err = authority.New(loaded)
				if err != nil {
					t.Fatal(err)
				}
				var shutdownOnce sync.Once
				var shutdownErr error
				stopAuthority = func() error {
					shutdownOnce.Do(func() { shutdownErr = a.Shutdown() })
					return shutdownErr
				}
				t.Cleanup(func() { _ = stopAuthority() })
				identity, err := a.GetTLSCertificate()
				if err != nil {
					t.Fatal(err)
				}
				router := chi.NewRouter()
				router.Use(func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						next.ServeHTTP(w, r.WithContext(authority.NewContext(r.Context(), a)))
					})
				})
				Route(router)
				server := httptest.NewUnstartedServer(router)
				server.TLS = &tls.Config{Certificates: []tls.Certificate{*identity}}
				server.StartTLS()
				t.Cleanup(server.Close)
				serverURL = server.URL
			} else {
				serverURL = "https://" + cfg.Address
				ctx, cancel := context.WithCancel(context.Background())
				command := exec.CommandContext(ctx, binary, configurationPath)
				command.Env = append(os.Environ(), "BIGFOOTPATH="+folder)
				command.Stderr = &binaryLog
				if err := command.Start(); err != nil {
					cancel()
					t.Fatal(err)
				}
				t.Cleanup(func() {
					cancel()
					_ = command.Wait()
				})
				stopBinary = func() {
					cancel()
					_ = command.Wait()
				}
				deadline := time.Now().Add(30 * time.Second)
				ready := false
				for time.Now().Before(deadline) {
					response, err := client.Get(serverURL + "/health")
					if err == nil {
						response.Body.Close()
						ready = response.StatusCode == http.StatusOK
						if ready {
							break
						}
					}
					time.Sleep(100 * time.Millisecond)
				}
				if !ready {
					t.Fatal("step-ca binary did not become ready")
				}
			}
			jwkSigner, err := gojose.NewSigner(gojose.SigningKey{
				Algorithm: gojose.EdDSA, Key: jwkPrivate,
			}, new(gojose.SignerOptions).WithType("JWT").WithHeader("kid", "test"))
			if err != nil {
				t.Fatal(err)
			}
			jwkToken := func(id, subject, audience string) string {
				t.Helper()
				// A token used after retirement must postdate the new process.
				now := time.Now().UTC()
				claims := jose.Claims{
					ID: id, Issuer: "test", Subject: subject,
					Audience:  []string{audience},
					IssuedAt:  jose.NewNumericDate(now),
					NotBefore: jose.NewNumericDate(now.Add(-time.Second)),
					Expiry:    jose.NewNumericDate(now.Add(time.Minute)),
				}
				payload, err := json.Marshal(claims)
				if err != nil {
					t.Fatal(err)
				}
				signed, err := jwkSigner.Sign(payload)
				if err != nil {
					t.Fatal(err)
				}
				compact, err := signed.CompactSerialize()
				if err != nil {
					t.Fatal(err)
				}
				return compact
			}
			postJSON := func(path string, input any, bearer string) (*http.Response, []byte) {
				t.Helper()
				body, err := json.Marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				request, err := http.NewRequest(http.MethodPost, serverURL+path, bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				if bearer != "" {
					request.Header.Set("Authorization", "Bearer "+bearer)
				}
				response, err := client.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				var data bytes.Buffer
				if _, err := data.ReadFrom(response.Body); err != nil {
					t.Fatal(err)
				}
				return response, data.Bytes()
			}
			var denialBody []byte
			checkUnauthorized := func(label string, response *http.Response, body []byte) {
				t.Helper()
				if response.StatusCode != http.StatusUnauthorized {
					t.Fatalf("%s status %d, want 401", label, response.StatusCode)
				}
				if denialBody == nil {
					denialBody = bytes.Clone(body)
				} else if !bytes.Equal(denialBody, body) {
					t.Fatalf("%s disclosed a different 401 response", label)
				}
			}
			checkJSONLimit := func(path, csr string) {
				t.Helper()
				if profile != composite.MLDSA44Ed25519 {
					return
				}
				body, err := json.Marshal(map[string]string{
					"csr": csr, "ott": "invalid-token",
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, extra := range []int{0, 1} {
					length := int(cfg.MaxCompositeRequestBytes()) + extra
					request, err := http.NewRequest(http.MethodPost, serverURL+path,
						io.MultiReader(bytes.NewReader(body),
							io.LimitReader(compositeHTTPSpaces{}, int64(length-len(body)))))
					if err != nil {
						t.Fatal(err)
					}
					request.ContentLength = int64(length)
					request.Header.Set("Content-Type", "application/json")
					request.Header.Set("Authorization", "Bearer invalid-token")
					response, err := client.Do(request)
					if err != nil {
						t.Fatal(err)
					}
					response.Body.Close()
					want := http.StatusUnauthorized
					if extra != 0 {
						want = http.StatusBadRequest
					}
					if response.StatusCode != want {
						t.Fatalf("%s JSON size %d status %d, want %d",
							path, length, response.StatusCode, want)
					}
				}
				request, err := http.NewRequest(http.MethodPost, serverURL+path,
					strings.NewReader(string(body)+`{}`))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Authorization", "Bearer invalid-token")
				response, err := client.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				if response.StatusCode != http.StatusBadRequest {
					t.Fatalf("%s accepted a second JSON object: %d", path, response.StatusCode)
				}
			}
			checkConcurrentLimit := func(path, csr string) {
				t.Helper()
				if profile != composite.MLDSA44Ed25519 {
					return
				}
				const clients = 16
				valid, err := json.Marshal(map[string]string{
					"csr": csr, "ott": "invalid-token",
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, extra := range []int{0, 1} {
					length := int(cfg.MaxCompositeRequestBytes()) + extra
					body := append(bytes.Clone(valid), bytes.Repeat([]byte{' '}, length-len(valid))...)
					want := http.StatusUnauthorized
					if extra != 0 {
						want = http.StatusBadRequest
					}
					started := time.Now()
					results := make(chan error, clients)
					var group sync.WaitGroup
					for range clients {
						group.Add(1)
						go func() {
							defer group.Done()
							request, err := http.NewRequest(http.MethodPost, serverURL+path, bytes.NewReader(body))
							if err != nil {
								results <- err
								return
							}
							request.Header.Set("Content-Type", "application/json")
							request.Header.Set("Authorization", "Bearer invalid-token")
							response, err := client.Do(request)
							if err != nil {
								results <- err
								return
							}
							response.Body.Close()
							if response.StatusCode != want {
								results <- fmt.Errorf("status %d, want %d", response.StatusCode, want)
								return
							}
							results <- nil
						}()
					}
					group.Wait()
					close(results)
					for err := range results {
						if err != nil {
							t.Fatalf("%s concurrent JSON size %d: %v", path, length, err)
						}
					}
					t.Logf("%s concurrent boundary: clients=%d body-bytes=%d status=%d elapsed=%s",
						path, clients, len(body), want, time.Since(started))
				}
			}
			checkSigned := func(response *http.Response, data []byte) []byte {
				t.Helper()
				if response.StatusCode != http.StatusCreated {
					t.Fatalf("composite HTTP status %d: %s", response.StatusCode, data)
				}
				var output SignResponse
				if err := json.Unmarshal(data, &output); err != nil {
					t.Fatal(err)
				}
				if len(output.CertChainPEM) != 2 ||
					!bytes.Equal(output.CertChainPEM[0].Raw, output.ServerPEM.Raw) ||
					!bytes.Equal(output.CertChainPEM[1].Raw, issuerDER) ||
					!bytes.Equal(output.CaPEM.Raw, issuerDER) {
					t.Fatal("composite HTTP response omitted or changed the issuer DER")
				}
				return output.ServerPEM.Raw
			}
			key, err := composite.Generate(suite.subject)
			if err != nil {
				t.Fatal(err)
			}
			csrDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "subject.example.invalid"},
				DNSNames: []string{"subject.example.invalid"},
			}, key, limits)
			if err != nil {
				t.Fatal(err)
			}
			csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
			checkJSONLimit("/sign", string(csrPEM))
			checkConcurrentLimit("/sign", string(csrPEM))
			wrongProfile := composite.MLDSA44Ed25519
			if wrongProfile == suite.subject {
				wrongProfile = composite.MLDSA65P256
			}
			wrongKey, err := composite.Generate(wrongProfile)
			if err != nil {
				t.Fatal(err)
			}
			wrongCSR, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "subject.example.invalid"},
			}, wrongKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			wrongCSRPEM := string(pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE REQUEST", Bytes: wrongCSR,
			}))
			response, _ := postJSON("/sign", map[string]any{
				"csr": wrongCSRPEM,
				"ott": jwkToken("wrong-sign", "subject.example.invalid", cfg.GetAudiences().Sign[0]),
			}, "")
			if response.StatusCode != http.StatusForbidden {
				t.Fatalf("cross-profile sign status %d", response.StatusCode)
			}
			signOTT := jwkToken("sign", "subject.example.invalid", cfg.GetAudiences().Sign[0])
			response, data := postJSON("/sign", map[string]any{
				"csr": string(csrPEM),
				"ott": signOTT,
			}, "")
			issuedDER := checkSigned(response, data)
			issued, err := composite.ParseCertificate(issuedDER, limits)
			if err != nil || issued.Profile() != profile || issued.SubjectPublicKey().Profile() != suite.subject ||
				issued.VerifySignature(issuerKey.PublicKey()) != nil {
				t.Fatalf("HTTP issued composite certificate: %v", err)
			}
			issuedMetadata, err := issued.Metadata()
			if err != nil {
				t.Fatal(err)
			}
			var initialCRLData []byte
			if a != nil {
				initialCRL, err := a.GetCertificateRevocationList()
				if err != nil {
					t.Fatalf("initial composite CRL: %v", err)
				}
				initialCRLData = initialCRL.Data
			} else {
				response, err := client.Get(serverURL + "/crl")
				if err != nil {
					t.Fatal(err)
				}
				initialCRLData, err = io.ReadAll(response.Body)
				response.Body.Close()
				if err != nil || response.StatusCode != http.StatusOK {
					t.Fatalf("initial composite CRL HTTP status %d: %v", response.StatusCode, err)
				}
			}
			rootCRL, err := composite.CreateRevocationListFromIssuer(&x509.RevocationList{
				Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Minute),
				NextUpdate: time.Now().Add(time.Hour),
			}, rootCert, rootKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			pathOptions := composite.ChainOptions{
				Time: time.Now().UTC(), Purpose: x509.ExtKeyUsageServerAuth,
				DERLimits: limits, MaxCertificates: 4, MaxCRLs: 2,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}
			if chain, err := composite.VerifyChain(rootDER,
				[][]byte{issuerDER, issuedDER},
				[][]byte{rootCRL, initialCRLData}, pathOptions); err != nil || len(chain) != 3 {
				t.Fatalf("issued composite chain with CRL: %v", err)
			}
			alg, err := jose.CompositeSignatureAlgorithm(suite.subject)
			if err != nil {
				t.Fatal(err)
			}
			signProof := func(id string, csrDER []byte, mutate func(*compositeHTTPRenewClaims), certificateDER ...[]byte) string {
				t.Helper()
				proofTime := time.Now().UTC()
				proofCertificateDER := issuedDER
				proofIssuerDER := issuerDER
				if len(certificateDER) != 0 {
					proofCertificateDER = certificateDER[0]
				}
				if len(certificateDER) > 1 {
					proofIssuerDER = certificateDER[1]
				}
				signer, err := gojose.NewSigner(gojose.SigningKey{
					Algorithm: alg, Key: compositeHTTPTokenSigner{key: key, alg: alg},
				}, new(gojose.SignerOptions).WithHeader(
					gojose.HeaderKey(jose.X5cInsecureKey),
					[]string{
						base64.StdEncoding.EncodeToString(proofCertificateDER),
						base64.StdEncoding.EncodeToString(proofIssuerDER),
					},
				))
				if err != nil {
					t.Fatal(err)
				}
				claims := compositeHTTPRenewClaims{Claims: jose.Claims{
					ID: id, Issuer: "step-ca-client/1.0", Subject: "subject.example.invalid",
					Audience:  []string{cfg.GetAudiences().Renew[0]},
					IssuedAt:  jose.NewNumericDate(proofTime),
					NotBefore: jose.NewNumericDate(proofTime.Add(-time.Second)),
					Expiry:    jose.NewNumericDate(proofTime.Add(time.Minute)),
				}, Operation: "renew"}
				if csrDER != nil {
					digest := sha256.Sum256(csrDER)
					claims.Operation = "rekey"
					claims.CSRHash = base64.RawURLEncoding.EncodeToString(digest[:])
					claims.Audience = cfg.Audience("/1.0/rekey")[:1]
				}
				if mutate != nil {
					mutate(&claims)
				}
				payload, err := json.Marshal(claims)
				if err != nil {
					t.Fatal(err)
				}
				signed, err := signer.Sign(payload)
				if err != nil {
					t.Fatal(err)
				}
				compact, err := signed.CompactSerialize()
				if err != nil {
					t.Fatal(err)
				}
				return compact
			}
			renewToken := func(id string, csrDER ...[]byte) string {
				if len(csrDER) == 0 {
					return signProof(id, nil, nil)
				}
				return signProof(id, csrDER[0], nil)
			}
			response, _ = postJSON("/renew", map[string]any{
				"token": renewToken("ambiguous-renew"),
			}, renewToken("header-renew"))
			if response.StatusCode != http.StatusBadRequest {
				t.Fatalf("dual-location renewal proof status %d", response.StatusCode)
			}
			response, data = postJSON("/renew", map[string]any{
				"token": signProof("body-wrong-audience", nil,
					func(c *compositeHTTPRenewClaims) {
						c.Audience = []string{"https://other.example.invalid/renew"}
					}),
			}, "")
			checkUnauthorized("body renewal proof audience", response, data)
			bodyRenewProof := renewToken("body-renew")
			response, data = postJSON("/renew", map[string]any{"token": bodyRenewProof}, "")
			checkSigned(response, data)
			response, data = postJSON("/renew", map[string]any{"token": bodyRenewProof}, "")
			checkUnauthorized("replayed body renewal proof", response, data)
			if profile == composite.MLDSA44Ed25519 {
				compact := strings.Split(renewToken("large-body-renew"), ".")
				if len(compact) != 3 {
					t.Fatal("invalid test renewal token")
				}
				payload, err := base64.RawURLEncoding.DecodeString(compact[1])
				if err != nil {
					t.Fatal(err)
				}
				signer, err := gojose.NewSigner(gojose.SigningKey{
					Algorithm: alg, Key: compositeHTTPTokenSigner{key: key, alg: alg},
				}, new(gojose.SignerOptions).
					WithHeader(gojose.HeaderKey(jose.X5cInsecureKey), []string{
						base64.StdEncoding.EncodeToString(issuedDER),
						base64.StdEncoding.EncodeToString(issuerDER),
					}).WithHeader("padding", strings.Repeat("x", 1<<20)))
				if err != nil {
					t.Fatal(err)
				}
				signed, err := signer.Sign(payload)
				if err != nil {
					t.Fatal(err)
				}
				largeProof, err := signed.CompactSerialize()
				if err != nil || len(largeProof) <= jose.MaxCompositeX5cTokenSize {
					t.Fatalf("large test proof was not created: %v", err)
				}
				response, data = postJSON("/renew", map[string]any{"token": largeProof}, "")
				checkSigned(response, data)
			}
			response, _ = postJSON("/renew", map[string]any{}, "")
			if response.StatusCode != http.StatusBadRequest {
				t.Fatalf("renewal without proof status %d", response.StatusCode)
			}
			alteredParts := strings.Split(renewToken("altered-proof"), ".")
			alteredSignature := []byte(alteredParts[2])
			if alteredSignature[0] == 'A' {
				alteredSignature[0] = 'B'
			} else {
				alteredSignature[0] = 'A'
			}
			alteredParts[2] = string(alteredSignature)
			response, data = postJSON("/renew", map[string]any{}, strings.Join(alteredParts, "."))
			checkUnauthorized("altered renewal signature", response, data)
			for name, change := range map[string]func(*compositeHTTPRenewClaims){
				"missing-jti": func(c *compositeHTTPRenewClaims) { c.ID = "" },
				"missing-iat": func(c *compositeHTTPRenewClaims) { c.IssuedAt = nil },
				"missing-nbf": func(c *compositeHTTPRenewClaims) { c.NotBefore = nil },
				"missing-exp": func(c *compositeHTTPRenewClaims) { c.Expiry = nil },
				"expired": func(c *compositeHTTPRenewClaims) {
					c.IssuedAt = jose.NewNumericDate(time.Now().Add(-10 * time.Minute))
					c.NotBefore = jose.NewNumericDate(time.Now().Add(-10 * time.Minute))
					c.Expiry = jose.NewNumericDate(time.Now().Add(-9 * time.Minute))
				},
				"long-lived": func(c *compositeHTTPRenewClaims) {
					c.Expiry = jose.NewNumericDate(time.Now().Add(6 * time.Minute))
				},
				"future-iat": func(c *compositeHTTPRenewClaims) {
					c.IssuedAt = jose.NewNumericDate(time.Now().Add(time.Minute))
					c.Expiry = jose.NewNumericDate(time.Now().Add(2 * time.Minute))
				},
				"wrong-audience": func(c *compositeHTTPRenewClaims) {
					c.Audience = []string{"https://other.example.invalid/renew"}
				},
			} {
				response, data = postJSON("/renew", map[string]any{}, signProof(name, nil, change))
				checkUnauthorized(name+" renewal proof", response, data)
			}
			otherKey, err := composite.Generate(suite.subject)
			if err != nil {
				t.Fatal(err)
			}
			otherCSR, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "other.example.invalid"},
			}, otherKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			response, data = postJSON("/sign", map[string]any{
				"csr": string(pem.EncodeToMemory(&pem.Block{
					Type: "CERTIFICATE REQUEST", Bytes: otherCSR,
				})),
				"ott": jwkToken("other-sign", "other.example.invalid", cfg.GetAudiences().Sign[0]),
			}, "")
			otherDER := checkSigned(response, data)
			response, data = postJSON("/renew", map[string]any{}, signProof(
				"substituted-x5c", nil, func(c *compositeHTTPRenewClaims) {
					c.Subject = "other.example.invalid"
				}, otherDER,
			))
			checkUnauthorized("substituted x5c", response, data)
			renewProof := renewToken("renew")
			if externalClient := os.Getenv("BIGFOOT_JWX_CLIENT_BIN"); externalClient != "" {
				clientImage, err := os.Open(externalClient)
				if err != nil {
					t.Fatal(err)
				}
				clientDigest := sha256.New()
				if _, err := io.Copy(clientDigest, clientImage); err != nil {
					clientImage.Close()
					t.Fatal(err)
				}
				if err := clientImage.Close(); err != nil {
					t.Fatal(err)
				}
				t.Logf("external JOSE HTTP client binary-sha256=%x", clientDigest.Sum(nil))
				if binary == "" {
					t.Fatal("external JOSE client requires a step-ca binary")
				}
				parts := strings.Split(renewProof, ".")
				if len(parts) != 3 {
					t.Fatal("invalid renewal proof")
				}
				claims, err := base64.RawURLEncoding.DecodeString(parts[1])
				if err != nil {
					t.Fatal(err)
				}
				privateDER, err := composite.MarshalPKCS8PrivateKey(key, limits)
				if err != nil {
					t.Fatal(err)
				}
				input, err := json.Marshal(map[string]any{
					"url":            serverURL + "/renew",
					"serverName":     "ca.example.invalid",
					"serviceRootPEM": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serviceDER}),
					"algorithm":      string(alg),
					"privatePKCS8":   privateDER,
					"certificateDER": [][]byte{issuedDER, issuerDER},
					"claims":         claims,
				})
				clear(privateDER)
				if err != nil {
					t.Fatal(err)
				}
				command := exec.Command(externalClient)
				command.Stdin = bytes.NewReader(input)
				var output bytes.Buffer
				command.Stdout = &output
				err = command.Run()
				clear(input)
				if err != nil {
					t.Fatalf("external JOSE HTTP client failed: %v", err)
				}
				var external struct {
					Status int    `json:"status"`
					Body   []byte `json:"body"`
					Token  string `json:"token"`
				}
				if err := json.Unmarshal(output.Bytes(), &external); err != nil {
					t.Fatal(err)
				}
				response = &http.Response{StatusCode: external.Status}
				data = external.Body
				renewProof = external.Token
				if renewProof == "" {
					t.Fatal("external client omitted renewal token")
				}
			} else {
				response, data = postJSON("/renew", map[string]any{}, renewProof)
			}
			renewedDER := checkSigned(response, data)
			response, data = postJSON("/renew", map[string]any{}, renewProof)
			checkUnauthorized("replayed renewal proof", response, data)
			renewed, err := composite.ParseCertificate(renewedDER, limits)
			if err != nil || !bytes.Equal(renewed.SubjectPublicKey().Bytes(), issued.SubjectPublicKey().Bytes()) {
				t.Fatalf("HTTP composite renewal: %v", err)
			}
			newKey, err := composite.Generate(suite.subject)
			if err != nil {
				t.Fatal(err)
			}
			newCSR, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "subject.example.invalid"},
			}, newKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			newCSRPEM := string(pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE REQUEST", Bytes: newCSR,
			}))
			response, _ = postJSON("/rekey", map[string]any{
				"token": renewToken("ambiguous-rekey", newCSR), "csr": newCSRPEM,
			}, renewToken("header-rekey", newCSR))
			if response.StatusCode != http.StatusBadRequest {
				t.Fatalf("dual-location rekey proof status %d", response.StatusCode)
			}
			bodyRekeyProof := renewToken("body-rekey", newCSR)
			response, data = postJSON("/rekey", map[string]any{
				"token": bodyRekeyProof, "csr": newCSRPEM,
			}, "")
			checkSigned(response, data)
			response, data = postJSON("/rekey", map[string]any{
				"token": bodyRekeyProof, "csr": newCSRPEM,
			}, "")
			checkUnauthorized("replayed body rekey proof", response, data)
			checkJSONLimit("/rekey", newCSRPEM)
			checkConcurrentLimit("/rekey", newCSRPEM)
			response, data = postJSON("/rekey", map[string]any{
				"csr": newCSRPEM,
			}, renewToken("renew-on-rekey"))
			checkUnauthorized("renew token on rekey", response, data)
			response, data = postJSON("/renew", map[string]any{}, renewToken("rekey-on-renew", newCSR))
			checkUnauthorized("rekey token on renew", response, data)
			response, data = postJSON("/rekey", map[string]any{
				"csr": newCSRPEM,
			}, renewToken("other-csr", csrDER))
			checkUnauthorized("substituted rekey CSR", response, data)
			for name, change := range map[string]func(*compositeHTTPRenewClaims){
				"wrong-operation": func(c *compositeHTTPRenewClaims) { c.Operation = "renew" },
				"wrong-audience": func(c *compositeHTTPRenewClaims) {
					c.Audience = []string{cfg.GetAudiences().Renew[0]}
				},
				"bare-audience": func(c *compositeHTTPRenewClaims) {
					c.Audience = []string{"/1.0/rekey"}
				},
				"wrong-digest": func(c *compositeHTTPRenewClaims) {
					c.CSRHash = base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))
				},
			} {
				response, data = postJSON("/rekey", map[string]any{
					"csr": newCSRPEM,
				}, signProof(name, newCSR, change))
				checkUnauthorized(name+" rekey proof", response, data)
			}
			foreignCSR, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "foreign.example.invalid"},
			}, newKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			response, data = postJSON("/rekey", map[string]any{
				"csr": string(pem.EncodeToMemory(&pem.Block{
					Type: "CERTIFICATE REQUEST", Bytes: foreignCSR,
				})),
			}, renewToken("foreign-subject", foreignCSR))
			checkUnauthorized("foreign rekey subject", response, data)
			response, _ = postJSON("/rekey", map[string]any{}, renewToken("missing-csr"))
			if response.StatusCode != http.StatusBadRequest {
				t.Fatalf("rekey without CSR status %d", response.StatusCode)
			}
			response, _ = postJSON("/rekey", map[string]any{
				"csr": wrongCSRPEM,
			}, renewToken("wrong-rekey", newCSR))
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("cross-profile rekey status %d", response.StatusCode)
			}
			rekeyProof := renewToken("rekey", newCSR)
			response, data = postJSON("/rekey", map[string]any{
				"csr": newCSRPEM,
			}, rekeyProof)
			rekeyedDER := checkSigned(response, data)
			response, data = postJSON("/rekey", map[string]any{
				"csr": newCSRPEM,
			}, rekeyProof)
			checkUnauthorized("replayed rekey proof", response, data)
			rekeyed, err := composite.ParseCertificate(rekeyedDER, limits)
			newPublic, publicErr := newKey.PublicKey()
			if err != nil || publicErr != nil ||
				!bytes.Equal(rekeyed.SubjectPublicKey().Bytes(), newPublic.Bytes()) {
				t.Fatalf("HTTP composite rekey: %v, %v", err, publicErr)
			}
			for _, der := range [][]byte{renewedDER, rekeyedDER} {
				certificate, err := composite.ParseCertificate(der, limits)
				if err != nil || certificate.VerifySignature(issuerKey.PublicKey()) != nil {
					t.Fatalf("renewed or rekeyed signature is invalid: %v", err)
				}
				metadata, err := certificate.Metadata()
				if err != nil || !bytes.Equal(metadata.RawSubject, issuedMetadata.RawSubject) ||
					!slices.Equal(metadata.DNSNames, issuedMetadata.DNSNames) ||
					metadata.NotAfter.Sub(metadata.NotBefore) != issuedMetadata.NotAfter.Sub(issuedMetadata.NotBefore) ||
					metadata.SerialNumber.Cmp(issuedMetadata.SerialNumber) == 0 {
					t.Fatalf("renewed or rekeyed attributes changed: %v", err)
				}
			}
			response, data = postJSON("/revoke", map[string]any{
				"serial": issuedMetadata.SerialNumber.String(), "passive": true,
				"ott": jwkToken("revoke", issuedMetadata.SerialNumber.String(), cfg.GetAudiences().Revoke[0]),
			}, "")
			if response.StatusCode != http.StatusOK {
				t.Fatalf("HTTP composite revoke status %d: %s", response.StatusCode, data)
			}
			crlResponse, err := client.Get(serverURL + "/crl")
			if err != nil {
				t.Fatal(err)
			}
			defer crlResponse.Body.Close()
			var crlBody bytes.Buffer
			if _, err := crlBody.ReadFrom(crlResponse.Body); err != nil {
				t.Fatal(err)
			}
			if crlResponse.StatusCode != http.StatusOK {
				t.Fatalf("HTTP composite CRL status %d: %s", crlResponse.StatusCode, crlBody.Bytes())
			}
			crl, err := composite.ParseRevocationList(crlBody.Bytes(), limits)
			if err != nil || crl.VerifySignature(issuerKey.PublicKey()) != nil || len(crl.RevokedEntries()) != 1 {
				t.Fatalf("HTTP composite CRL: %v", err)
			}
			if _, err := composite.VerifyChain(rootDER,
				[][]byte{issuerDER, issuedDER},
				[][]byte{rootCRL, crlBody.Bytes()}, pathOptions); err == nil {
				t.Fatal("revoked composite chain passed CRL verification")
			}
			response, data = postJSON("/renew", map[string]any{}, renewToken("revoked-renew"))
			checkUnauthorized("revoked composite certificate", response, data)
			if a != nil {
				if err := stopAuthority(); err != nil {
					t.Fatal(err)
				}
			} else {
				stopBinary()
				if suite.issuer == composite.MLDSA44Ed25519 && suite.issuer == suite.subject {
					testRetiredGeneration(t, binary, configurationPath, client, issuerDER, renewedDER, crlBody.Bytes(), rootCert, rootKey, profile, limits, jwkToken, string(csrPEM))
				}
				if logFormat != "" {
					gotOTT := strings.Contains(binaryLog.String(), signOTT)
					wantOTT := strings.HasPrefix(logFormat, "audit-")
					if gotOTT != wantOTT {
						t.Errorf("binary log includes OTT = %t, want %t for %s", gotOTT, wantOTT, logFormat)
					}
				}
			}
			stored, err := db.New(cfg.DB)
			if err != nil {
				t.Fatal(err)
			}
			defer stored.Shutdown()
			database := stored.(*db.DB)
			for _, der := range [][]byte{issuedDER, renewedDER, rekeyedDER} {
				certificate, err := composite.ParseCertificate(der, limits)
				if err != nil {
					t.Fatal(err)
				}
				metadata, err := certificate.Metadata()
				if err != nil {
					t.Fatal(err)
				}
				reloaded, err := database.GetCompositeCertificate(metadata.SerialNumber.String(), profile, limits)
				if err != nil || !bytes.Equal(reloaded.RawDER(), der) {
					t.Fatalf("composite DER changed in bbolt: %v", err)
				}
			}
		})
	}
}
