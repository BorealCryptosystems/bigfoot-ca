//go:build go1.27

package mldsa_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
)

func TestRealClassicIssuerBinding(t *testing.T) {
	const isolatedChild = "BIGFOOT_TEST_MLDSA_CLASSIC_TEST_CHILD"
	const completedMarker = "BIGFOOT_TEST_MLDSA_CLASSIC_TEST_COMPLETED"
	switch os.Getenv(isolatedChild) {
	case "":
		ctx := context.Background()
		cancel := func() {}
		timeout := "0"
		if deadline, ok := t.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				t.Fatal("classic issuer binding test deadline has elapsed")
			}
			ctx, cancel = context.WithDeadline(ctx, deadline)
			timeout = remaining.String()
		}
		defer cancel()
		markerPath := filepath.Join(t.TempDir(), "child-completed")
		// The parent owns repetition. Each child executes the business test once.
		command := exec.CommandContext(ctx, os.Args[0],
			"-test.run=^TestRealClassicIssuerBinding$", "-test.v",
			"-test.count=1", "-test.timeout="+timeout)
		command.Env = append(os.Environ(), isolatedChild+"=1", completedMarker+"="+markerPath)
		command.Stdout = os.Stdout
		command.Stderr = os.Stderr
		if err := command.Run(); err != nil {
			t.Fatalf("isolated classic issuer binding test failed: %v", err)
		}
		marker, err := os.ReadFile(markerPath)
		if err != nil || string(marker) != "completed" {
			t.Fatal("isolated classic issuer binding test did not complete its business case")
		}
		return
	case "1":
	default:
		t.Fatal("invalid classic issuer binding test process marker")
	}

	binary := os.Getenv("BIGFOOT_CA_BIN")
	if binary == "" {
		t.Fatal("a CA binary built with the supported Go toolchain is required")
	}
	opened, err := os.Open(binary)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, opened); err != nil {
		_ = opened.Close()
		t.Fatal(err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
	t.Logf("selected classic CA binary %s sha256=%x", binary, digest.Sum(nil))
	realClassicIssuerBindingCase(t, binary)
	if err := os.WriteFile(os.Getenv(completedMarker), []byte("completed"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func realClassicIssuerBindingCase(t *testing.T, binary string) {
	t.Helper()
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
		pki.WithProvisioner("mldsa-classic"),
		pki.WithDeploymentType(pki.StandaloneDeployment),
		pki.WithX509Profile("classic"),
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
	configPath := filepath.Join(bigfootPath, "config", "ca.json")
	initializeIssuerBindingStore(t, configPath, password)
	issuerKeyPath := filepath.Join(bigfootPath, "secrets", "intermediate_ca_key")
	originalKey, err := os.ReadFile(issuerKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := os.ReadFile(filepath.Join(bigfootPath, "secrets", "root_ca_key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issuerKeyPath, wrongKey, 0o600); err != nil {
		t.Fatal(err)
	}
	serverEnvironment := append(os.Environ(), "BIGFOOTPATH="+bigfootPath, "TEMP="+temp, "TMP="+temp)
	expectRealCAStartupRefusal(t, binary, configPath, passwordFile,
		serverEnvironment, address, "signing key does not match expected public key")
	t.Log("real classic CA refused a mismatched issuer key before listening: PASS")
	if err := os.WriteFile(issuerKeyPath, originalKey, 0o600); err != nil {
		t.Fatal(err)
	}
	rootPEM, err := os.ReadFile(filepath.Join(bigfootPath, "certs", "root_ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("classic root certificate is invalid")
	}
	realClassicHealthAfterRestore(t, binary, configPath, passwordFile,
		serverEnvironment, address, roots)
	t.Log("real classic CA restarted after restoring its matching key: PASS")
}

func realClassicHealthAfterRestore(t *testing.T, binary, configPath, passwordFile string,
	environment []string, address string, roots *x509.CertPool) {
	t.Helper()
	command := exec.Command(binary, configPath, "--password-file="+passwordFile)
	command.Env = environment
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	}()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: transport}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var lastError error
	lastStatus := 0
	for ctx.Err() == nil {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet,
			"https://"+address+"/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		lastError = err
		if err == nil {
			lastStatus = response.StatusCode
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("classic CA did not become healthy after key restoration: status=%d, client-error=%v",
		lastStatus, lastError)
}
