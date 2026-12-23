//go:build go1.27

package mldsa_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	stepca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// Initialize with the matching issuer before testing startup refusals. A missing
// store would otherwise mask the key and profile checks under test. Each later
// process must open this same store without permission to recreate it.
func initializeIssuerBindingStore(t *testing.T, configPath string, password []byte) {
	t.Helper()
	cfg, err := config.LoadConfiguration(configPath)
	if err != nil {
		t.Fatal(err)
	}
	service, err := stepca.New(cfg, stepca.WithPassword(password), stepca.WithLocalStoreInitialization(true))
	if err != nil {
		t.Fatalf("initialize local issuer store: %v", err)
	}
	if err := service.Stop(); err != nil {
		t.Fatalf("close initialized issuer store: %v", err)
	}
}

func TestRealMLDSAStartupTLS(t *testing.T) {
	profile := os.Getenv("BIGFOOT_TEST_MLDSA_PROFILE")
	caBinary := os.Getenv("BIGFOOT_CA_BIN")
	cliBinary := os.Getenv("BIGFOOT_CLI_BIN")
	if (profile != "ML-DSA-44" && profile != "ML-DSA-65" && profile != "ML-DSA-87") ||
		caBinary == "" || cliBinary == "" {
		t.Fatal("a supported profile and CA/CLI binaries are required")
	}
	if runtime.GOOS == "linux" && os.Getenv("BIGFOOT_OPENSSL_BIN") == "" {
		t.Fatal("the Linux interoperability test requires OpenSSL")
	}
	temp := t.TempDir()
	bigfootPath := filepath.Join(temp, "bigfoot")
	t.Setenv("BIGFOOTPATH", bigfootPath)
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	password := []byte(base64.RawStdEncoding.EncodeToString(secret))
	passwordFile := filepath.Join(temp, "password")
	if err := os.WriteFile(passwordFile, password, 0o600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	acmeAddress := reserveMLDSAIntegrationAddress(t)
	ca, err := pki.New(apiv1.Options{Type: apiv1.SoftCAS, IsCreator: true},
		pki.WithAddress(address),
		pki.WithACMEAddress(acmeAddress),
		pki.WithACMEPublicURL("https://"+acmeAddress),
		pki.WithDNSNames([]string{"127.0.0.1"}),
		pki.WithProvisioner("mldsa"),
		pki.WithDeploymentType(pki.StandaloneDeployment),
		pki.WithX509Profile(profile),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.GenerateKeyPairs(password); err != nil {
		t.Fatal(err)
	}
	root, err := ca.GenerateRootCertificate("mldsa", "mldsa", "mldsa", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.GenerateIntermediateCertificate("mldsa", "mldsa", "mldsa", root, password); err != nil {
		t.Fatal(err)
	}
	if err := ca.Save(); err != nil {
		t.Fatal(err)
	}
	rootPEM, err := os.ReadFile(filepath.Join(bigfootPath, "certs", "root_ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("root certificate is invalid")
	}
	configPath := filepath.Join(bigfootPath, "config", "ca.json")
	storedConfig, err := config.LoadConfiguration(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// The Windows test has no portable process signal for graceful shutdown.
		// bbolt can reopen its committed state after this test kills the process.
		storedConfig.DB.Type = "bbolt"
		storedConfig.DB.DataSource = filepath.Join(temp, "ca-bbolt.db")
		storedConfig.DB.ValueDir = ""
	}
	storedConfig.CRL = &config.CRLConfig{
		Enabled:          true,
		GenerateOnRevoke: true,
		CacheDuration:    &provisioner.Duration{Duration: time.Hour},
	}
	if err := storedConfig.Commit(); err != nil {
		t.Fatal(err)
	}
	serverEnvironment := append(os.Environ(), "BIGFOOTPATH="+bigfootPath, "TEMP="+temp, "TMP="+temp)
	expectRealCAStartupRefusal(t, caBinary, configPath, passwordFile,
		serverEnvironment, address, "local authority store absent or inaccessible")
	initializeIssuerBindingStore(t, configPath, password)
	issuerKeyPath := filepath.Join(bigfootPath, "secrets", "intermediate_ca_key")
	originalIssuerKey, err := os.ReadFile(issuerKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := os.ReadFile(filepath.Join(bigfootPath, "secrets", "root_ca_key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuerKeyPath, rootKey, 0o600); err != nil {
		t.Fatal(err)
	}
	expectRealCAStartupRefusal(t, caBinary, configPath, passwordFile,
		serverEnvironment, address, "signing key does not match expected public key")
	if err := os.WriteFile(issuerKeyPath, originalIssuerKey, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Log("substituted issuer key refused before listening: PASS")
	storedConfig.AuthorityConfig.X509Profile = "classic"
	if err := storedConfig.Commit(); err != nil {
		t.Fatal(err)
	}
	expectRealCAStartupRefusal(t, caBinary, configPath, passwordFile,
		serverEnvironment, address, "issuer key requires an explicit ML-DSA profile")
	storedConfig.AuthorityConfig.X509Profile = profile
	storedConfig.KMS = &kmsapi.Options{Type: kmsapi.AmazonKMS}
	if err := storedConfig.Commit(); err != nil {
		t.Fatal(err)
	}
	expectRealCAStartupRefusal(t, caBinary, configPath, passwordFile,
		serverEnvironment, address, capability.KeyProviderReason)
	storedConfig.KMS = nil
	if err := storedConfig.Commit(); err != nil {
		t.Fatal(err)
	}
	t.Log("classic profile and external KMS refused before listening: PASS")
	command := exec.Command(caBinary, configPath, "--password-file="+passwordFile)
	command.Env = serverEnvironment
	// The inherited HTTP logger can emit an OTT; do not retain server output.
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    roots,
		}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	url := fmt.Sprintf("https://%s/health", address)
	var lastError error
	for ctx.Err() == nil {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				state := response.TLS
				if state == nil || state.Version != tls.VersionTLS13 ||
					len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
					state.PeerCertificates[0].SignatureAlgorithm.String() != profile ||
					state.PeerCertificates[0].PublicKeyAlgorithm != x509.MLDSA {
					t.Fatal("server identity or verified TLS chain does not match profile")
				}
				t.Logf("real CA startup and verified TLS 1.3 identity %s: PASS", profile)
				if openSSL := os.Getenv("BIGFOOT_OPENSSL_BIN"); openSSL != "" {
					checkOpenSSLTLS(t, openSSL, address,
						filepath.Join(bigfootPath, "certs", "root_ca.crt"), profile)
				}
				untrustedTransport := &http.Transport{TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS13,
					MaxVersion: tls.VersionTLS13,
					RootCAs:    x509.NewCertPool(),
				}}
				t.Cleanup(untrustedTransport.CloseIdleConnections)
				untrusted := &http.Client{Timeout: 3 * time.Second, Transport: untrustedTransport}
				if response, err := untrusted.Get(url); err == nil {
					_ = response.Body.Close()
					t.Fatal("TLS accepted a CA outside the client's trust anchors")
				} else {
					var unknownAuthority x509.UnknownAuthorityError
					if !errors.As(err, &unknownAuthority) {
						t.Fatalf("TLS rejected the untrusted CA for another reason: %v", err)
					}
				}
				t.Logf("real TLS refused an untrusted CA %s: PASS", profile)
				issued, issuer, issuedKey := verifyRealHTTPMLDSAIssuance(t, client, cliBinary, command.Env,
					"https://"+address, filepath.Join(bigfootPath, "certs", "root_ca.crt"),
					passwordFile, profile, roots)
				originalIssued := issued
				issued, issuedKey = verifyRealMLDSALifecycle(t, "https://"+address,
					profile, roots, issued, issuer, issuedKey)
				verifyRealMLDSARevocation(t, client, "https://"+address,
					filepath.Join(bigfootPath, "certs", "root_ca.crt"), profile,
					issued, issuer, issuedKey, roots)
				if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
					var stopErr error
					if runtime.GOOS == "linux" {
						stopErr = command.Process.Signal(os.Interrupt)
					} else {
						stopErr = command.Process.Kill()
					}
					if stopErr != nil {
						t.Fatal(stopErr)
					}
					stopped := make(chan error, 1)
					go func() { stopped <- command.Wait() }()
					select {
					case <-stopped:
					case <-time.After(15 * time.Second):
						_ = command.Process.Kill()
						t.Fatal("CA did not stop within recovery supervision")
					}
					client.CloseIdleConnections()
					registry, err := db.New(storedConfig.DB)
					if err != nil {
						t.Fatalf("cannot reopen issuance register: %v", err)
					}
					for _, expected := range []*x509.Certificate{originalIssued, issued} {
						persisted, err := registry.GetCertificate(expected.SerialNumber.String())
						if err != nil || persisted == nil || !bytes.Equal(persisted.Raw, expected.Raw) {
							t.Fatal("issuance register lost a lifecycle certificate")
						}
					}
					revoked, err := registry.IsRevoked(issued.SerialNumber.String())
					if err != nil || !revoked {
						t.Fatal("issuance register lost the revocation state")
					}
					if err := registry.Shutdown(); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(issuerKeyPath, rootKey, 0o600); err != nil {
						t.Fatal(err)
					}
					expectRealCAStartupRefusal(t, caBinary, configPath, passwordFile,
						serverEnvironment, address, "signing key does not match expected public key")
					if err := os.WriteFile(issuerKeyPath, originalIssuerKey, 0o600); err != nil {
						t.Fatal(err)
					}
					restarted := exec.Command(caBinary, configPath, "--password-file="+passwordFile)
					restarted.Env = serverEnvironment
					restarted.Stdout = io.Discard
					restarted.Stderr = io.Discard
					if err := restarted.Start(); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						_ = restarted.Process.Kill()
						_ = restarted.Wait()
					})
					recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer recoveryCancel()
					healthy := false
					for recoveryCtx.Err() == nil {
						request, err := http.NewRequestWithContext(recoveryCtx, http.MethodGet, url, nil)
						if err != nil {
							t.Fatal(err)
						}
						response, err := client.Do(request)
						if err == nil {
							_, _ = io.Copy(io.Discard, response.Body)
							_ = response.Body.Close()
							if response.StatusCode == http.StatusOK {
								healthy = true
								break
							}
						}
						time.Sleep(100 * time.Millisecond)
					}
					if !healthy {
						t.Fatal("CA did not restart after a refused issuer key")
					}
					crlResponse, err := client.Get("https://" + address + "/crl")
					if err != nil {
						t.Fatal(err)
					}
					defer crlResponse.Body.Close()
					if crlResponse.StatusCode != http.StatusOK {
						t.Fatalf("recovered CRL status = %d", crlResponse.StatusCode)
					}
					crlDER, err := io.ReadAll(io.LimitReader(crlResponse.Body, (1<<20)+1))
					if err != nil || len(crlDER) > 1<<20 {
						t.Fatal("recovered CRL is unreadable or too large")
					}
					crl, err := x509util.ParseRevocationList(crlDER)
					if err != nil || crl.CheckSignatureFrom(issuer) != nil {
						t.Fatal("recovered CRL does not verify against the issued chain")
					}
					found := false
					for _, entry := range crl.RevokedCertificateEntries {
						if entry.SerialNumber.Cmp(issued.SerialNumber) == 0 {
							found = true
							break
						}
					}
					if !found {
						t.Fatal("recovered CRL lost the revoked certificate")
					}
					revokedClient := realLifecycleClient(t, roots, issued, issuer, issuedKey)
					status, body := realLifecycleRequest(t, revokedClient,
						"https://"+address+"/1.0/renew", nil)
					if status < 400 || status >= 500 || bytes.Contains(body, []byte(`"crt"`)) {
						t.Fatalf("restarted CA renewed a revoked certificate: status %d", status)
					}
					t.Logf("real CA resumed after refusal with its issued certificate and CRL %s: PASS", profile)
				}
				return
			}
			lastError = fmt.Errorf("health status %d", response.StatusCode)
		} else {
			lastError = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("CA did not become healthy within startup supervision: %v", lastError)
}

func reserveMLDSAIntegrationAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func checkOpenSSLTLS(t *testing.T, binary, address, rootFile, profile string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "s_client", "-connect", address,
		"-tls1_3", "-CAfile", rootFile, "-verify_return_error",
		"-verify_ip", "127.0.0.1", "-brief", "-trace")
	command.Stdin = bytes.NewReader(nil)
	output, err := command.CombinedOutput()
	if ctx.Err() != nil || err != nil ||
		!bytes.Contains(output, []byte("Protocol version: TLSv1.3")) ||
		!bytes.Contains(output, []byte("Verification: OK")) {
		t.Fatalf("OpenSSL TLS verification failed: exit=%v, protocol=%v, chain=%v; output withheld (%d bytes)",
			err, bytes.Contains(output, []byte("Protocol version: TLSv1.3")),
			bytes.Contains(output, []byte("Verification: OK")), len(output))
	}
	expectedScheme := map[string]string{
		"ML-DSA-44": "mldsa44 (0x0904)",
		"ML-DSA-65": "mldsa65 (0x0905)",
		"ML-DSA-87": "mldsa87 (0x0906)",
	}[profile]
	if expectedScheme == "" || !bytes.Contains(output, []byte("Signature Algorithm: "+expectedScheme)) {
		t.Fatal("OpenSSL TLS trace did not show the expected ML-DSA signature scheme")
	}
	t.Logf("OpenSSL verified TLS 1.3; CertificateVerify scheme %s: PASS", expectedScheme)
}

func expectRealCAStartupRefusal(t *testing.T, binary, configPath, passwordFile string,
	environment []string, address, expectedReason string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, configPath, "--password-file="+passwordFile)
	command.Env = environment
	output, err := command.CombinedOutput()
	if ctx.Err() != nil || err == nil || !strings.Contains(string(output), expectedReason) {
		password, _ := os.ReadFile(passwordFile)
		safe := strings.ReplaceAll(string(output), string(password), "<redacted>")
		safe = strings.ReplaceAll(safe, filepath.Dir(filepath.Dir(configPath)), "<step-path>")
		if strings.Contains(safe, "-----BEGIN") || strings.Contains(safe, "eyJ") {
			safe = "<potentially sensitive output withheld>"
		}
		t.Fatalf("CA refusal reason: expected %q, sanitized output %q", expectedReason, safe)
	}
	if connection, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
		_ = connection.Close()
		t.Fatal("rejected CA configuration left a listening process")
	}
}

func verifyRealHTTPMLDSAIssuance(t *testing.T, client *http.Client, cliBinary string,
	environment []string, caURL, rootFile, passwordFile, profile string, roots *x509.CertPool) (*x509.Certificate, *x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := keyutil.GenerateSigner(profile, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"example.test"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	status, body := realCASignRequest(t, client, cliBinary, environment,
		caURL, rootFile, passwordFile, csrDER)
	if status != http.StatusCreated {
		t.Fatalf("real CA issuance status = %d", status)
	}
	var signed struct {
		Certificate string `json:"crt"`
		Issuer      string `json:"ca"`
	}
	if err := json.Unmarshal(body, &signed); err != nil {
		t.Fatal(err)
	}
	leafBlock, _ := pem.Decode([]byte(signed.Certificate))
	issuerBlock, _ := pem.Decode([]byte(signed.Issuer))
	if leafBlock == nil || issuerBlock == nil {
		t.Fatal("real CA response omitted a certificate")
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.SignatureAlgorithm.String() != profile || leaf.PublicKeyAlgorithm != x509.MLDSA ||
		issuer.SignatureAlgorithm.String() != profile {
		t.Fatal("real CA issuance did not preserve the ML-DSA profile")
	}
	intermediates := x509.NewCertPool()
	intermediates.AddCert(issuer)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, DNSName: "example.test",
	}); err != nil {
		t.Fatalf("real CA response did not verify: %v", err)
	}
	realCheckIssuedEncodingAndRefusals(t, leaf, issuer, rootFile, profile)
	t.Logf("real provisioner and HTTP issuance %s: PASS", profile)
	if openSSL := os.Getenv("BIGFOOT_OPENSSL_BIN"); openSSL != "" {
		verifyOpenSSLCertificate(t, openSSL, rootFile, []byte(signed.Certificate), []byte(signed.Issuer))
	}

	otherProfile := "ML-DSA-44"
	if profile == otherProfile {
		otherProfile = "ML-DSA-65"
	}
	otherKey, err := keyutil.GenerateSigner(otherProfile, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	otherCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"example.test"},
	}, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	status, body = realCASignRequest(t, client, cliBinary, environment,
		caURL, rootFile, passwordFile, otherCSR)
	if status != http.StatusBadRequest || bytes.Contains(body, []byte(`"crt"`)) {
		t.Fatalf("real CA did not refuse a wrong CSR parameter set: status %d", status)
	}
	t.Log("real CA refused a wrong CSR parameter set: PASS")

	classicKey, err := keyutil.GenerateSigner("EC", "P-256", 0)
	if err != nil {
		t.Fatal(err)
	}
	classicCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"example.test"},
	}, classicKey)
	if err != nil {
		t.Fatal(err)
	}
	status, body = realCASignRequest(t, client, cliBinary, environment,
		caURL, rootFile, passwordFile, classicCSR)
	if status != http.StatusBadRequest || bytes.Contains(body, []byte(`"crt"`)) {
		t.Fatalf("real CA did not refuse a classical CSR: status %d", status)
	}
	t.Log("real CA refused a classical CSR: PASS")

	invalidCSR := append([]byte(nil), csrDER...)
	invalidCSR[len(invalidCSR)-1] ^= 1
	status, body = realCASignRequest(t, client, cliBinary, environment,
		caURL, rootFile, passwordFile, invalidCSR)
	if status != http.StatusBadRequest || bytes.Contains(body, []byte(`"crt"`)) {
		t.Fatalf("real CA did not refuse invalid CSR possession proof: status %d", status)
	}
	t.Log("real CA refused invalid CSR possession proof: PASS")
	return leaf, issuer, key
}

func verifyRealMLDSARevocation(t *testing.T, client *http.Client, caURL, rootFile, profile string,
	issued, issuer *x509.Certificate, key crypto.Signer, roots *x509.CertPool) {
	t.Helper()
	serial := issued.SerialNumber.String()
	mtls := realLifecycleClient(t, roots, issued, issuer, key)
	revokeJSON, err := json.Marshal(struct {
		Serial     string `json:"serial"`
		ReasonCode int    `json:"reasonCode"`
		Passive    bool   `json:"passive"`
	}{Serial: serial, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	wrongSerialJSON := bytes.Replace(revokeJSON, []byte(serial), []byte(serial+"1"), 1)
	wrongStatus, wrongBody := realLifecycleRequest(t, mtls, caURL+"/1.0/revoke", wrongSerialJSON)
	if wrongStatus != http.StatusForbidden || bytes.Contains(wrongBody, []byte(`"crt"`)) {
		t.Fatalf("real CA accepted a mismatched revocation serial: status %d", wrongStatus)
	}
	beforeStatus, beforeBody, beforeConn := realTracedLifecycleRequest(t, mtls,
		caURL+"/1.0/renew", nil)
	if beforeStatus != http.StatusCreated {
		t.Fatalf("real CA refused renewal before revocation: status %d", beforeStatus)
	}
	_ = realLifecycleCertificate(t, beforeBody, profile, issuer, roots)
	revokeStatus, _, revokeConn := realTracedLifecycleRequest(t, mtls,
		caURL+"/1.0/revoke", revokeJSON)
	if revokeStatus != http.StatusOK {
		t.Fatalf("real CA revocation status = %d", revokeStatus)
	}
	if !revokeConn.Reused || revokeConn.Conn != beforeConn.Conn {
		t.Fatal("revocation did not use the established mTLS connection")
	}
	afterStatus, afterBody, afterConn := realTracedLifecycleRequest(t, mtls,
		caURL+"/1.0/renew", nil)
	if !afterConn.Reused || afterConn.Conn != beforeConn.Conn {
		t.Fatal("post-revocation request did not reuse the established mTLS connection")
	}
	if afterStatus != http.StatusUnauthorized || bytes.Contains(afterBody, []byte(`"crt"`)) {
		t.Fatalf("real CA renewed a revoked certificate on a persistent mTLS connection: status %d", afterStatus)
	}
	t.Log("real CA refused renewal after revocation on the same mTLS connection: PASS")
	replayed, err := mtls.Post(caURL+"/1.0/revoke", "application/json", bytes.NewReader(revokeJSON))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(replayed.Body, 1<<20))
	_ = replayed.Body.Close()
	if replayed.StatusCode < 400 || replayed.StatusCode >= 500 {
		t.Fatalf("real CA accepted duplicate revocation: status %d", replayed.StatusCode)
	}
	crlResponse, err := client.Get(caURL + "/crl")
	if err != nil {
		t.Fatal(err)
	}
	defer crlResponse.Body.Close()
	if crlResponse.StatusCode != http.StatusOK {
		t.Fatalf("real CA CRL status = %d", crlResponse.StatusCode)
	}
	crlDER, err := io.ReadAll(io.LimitReader(crlResponse.Body, (1<<20)+1))
	if err != nil || len(crlDER) > 1<<20 {
		t.Fatal("CRL is unreadable or exceeds test bound")
	}
	crl, err := x509util.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	if crl.SignatureAlgorithm.String() != profile {
		t.Fatal("CRL signature algorithm does not match profile")
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		t.Fatalf("CRL signature does not verify: %v", err)
	}
	realCheckCRLEncodingAndRefusals(t, crl, crlDER, issuer, rootFile, profile)
	if openSSL := os.Getenv("BIGFOOT_OPENSSL_BIN"); openSSL != "" {
		verifyOpenSSLCRL(t, openSSL, issuer, crlDER)
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(issued.SerialNumber) == 0 {
			t.Logf("real CA revocation and verified CRL %s: PASS", profile)
			return
		}
	}
	t.Fatal("revoked certificate is absent from the signed CRL")
}

func verifyOpenSSLCertificate(t *testing.T, binary, rootFile string, leafPEM, issuerPEM []byte) {
	t.Helper()
	dir := t.TempDir()
	leafFile := filepath.Join(dir, "leaf.pem")
	issuerFile := filepath.Join(dir, "issuer.pem")
	if err := os.WriteFile(leafFile, leafPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuerFile, issuerPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "verify", "-CAfile", rootFile,
		"-untrusted", issuerFile, leafFile)
	output, err := command.CombinedOutput()
	if ctx.Err() != nil || err != nil || !bytes.Contains(output, []byte(": OK")) {
		t.Fatalf("OpenSSL certificate verification failed; output withheld (%d bytes)", len(output))
	}
	t.Log("OpenSSL verified the ML-DSA certificate chain: PASS")
}

func verifyOpenSSLCRL(t *testing.T, binary string, issuer *x509.Certificate, crlDER []byte) {
	t.Helper()
	dir := t.TempDir()
	issuerFile := filepath.Join(dir, "issuer.pem")
	crlFile := filepath.Join(dir, "crl.der")
	issuerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw})
	if err := os.WriteFile(issuerFile, issuerPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlFile, crlDER, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "crl", "-in", crlFile,
		"-inform", "DER", "-CAfile", issuerFile, "-verify", "-noout")
	output, err := command.CombinedOutput()
	if ctx.Err() != nil || err != nil || !bytes.Contains(output, []byte("verify OK")) {
		t.Fatalf("OpenSSL CRL verification failed; output withheld (%d bytes)", len(output))
	}
	t.Log("OpenSSL verified the ML-DSA CRL: PASS")
}

func realCASignRequest(t *testing.T, client *http.Client, cliBinary string,
	environment []string, caURL, rootFile, passwordFile string, csrDER []byte) (int, []byte) {
	t.Helper()
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	tokenCommand := exec.Command(cliBinary, "ca", "token", "example.test",
		"--issuer=mldsa", "--provisioner-password-file="+passwordFile,
		"--ca-url="+caURL, "--root="+rootFile)
	tokenCommand.Env = environment
	tokenOutput, err := tokenCommand.Output()
	if err != nil {
		t.Fatal("real provisioner did not issue an authorization token")
	}
	token := strings.TrimSpace(string(tokenOutput))
	if token == "" || strings.Contains(token, "\n") {
		t.Fatal("authorization token format is invalid")
	}
	requestJSON, err := json.Marshal(struct {
		CSR string `json:"csr"`
		OTT string `json:"ott"`
	}{CSR: string(csrPEM), OTT: token})
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Post(caURL+"/1.0/sign", "application/json", bytes.NewReader(requestJSON))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(body) > 1<<20 {
		t.Fatal(err)
	}
	return response.StatusCode, body
}
