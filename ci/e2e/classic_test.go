package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func testListenerAddresses(t *testing.T) (string, string) {
	addresses := reserveTestAddresses(t, 2)
	return addresses[0], addresses[1]
}

// Hold all requested loopback ports until the OS has chosen distinct addresses.
func reserveTestAddresses(t *testing.T, count int) []string {
	t.Helper()
	addrs := make([]string, count)
	for i := range addrs {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := ln.Close(); err != nil {
				t.Error(err)
			}
		}()
		addrs[i] = ln.Addr().String()
	}
	return addrs
}

func TestClassicCAAndCLI(t *testing.T) {
	exerciseClassicCA(t, false)
}

func TestListenerContracts(t *testing.T) {
	exerciseClassicCA(t, true)
}

func exerciseClassicCA(t *testing.T, withACME bool) {
	t.Helper()
	stepBin := os.Getenv("BIGFOOT_CLI_BIN")
	caBin := os.Getenv("BIGFOOT_CA_BIN")
	if stepBin == "" || caBin == "" {
		t.Fatal("binary paths are required")
	}

	// t.TempDir owns all demonstration keys and removes them after the test.
	dir := t.TempDir()
	stepPath := filepath.Join(dir, "step")
	passwordFile := filepath.Join(dir, "password")
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passwordFile, []byte(base64.RawStdEncoding.EncodeToString(password)), 0600); err != nil {
		t.Fatal(err)
	}

	ports := 2
	if withACME {
		ports = 4
	}
	addresses := reserveTestAddresses(t, ports)
	address, acmeAddress := addresses[0], addresses[1]
	caURL := "https://" + address
	env := append(os.Environ(), "BIGFOOTPATH="+stepPath, "TEMP="+dir, "TMP="+dir)

	args := []string{
		"ca", "init",
		"--deployment-type=standalone",
		"--name=bigfoot-classic",
		"--dns=127.0.0.1",
		"--address=" + address,
		"--acme-address=" + acmeAddress,
		"--acme-public-url=https://" + acmeAddress,
		"--provisioner=baseline",
		"--password-file=" + passwordFile,
		"--provisioner-password-file=" + passwordFile,
	}
	if withACME {
		args = append(args, "--acme")
	}
	run(t, env, stepBin, "ca init", args...)

	configFile := filepath.Join(stepPath, "config", "ca.json")
	// Exercise the explicit classic profile on the real server.
	configBytes, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	var configData map[string]json.RawMessage
	if err := json.Unmarshal(configBytes, &configData); err != nil {
		t.Fatal(err)
	}
	if withACME {
		// The test force-stops the server before querying its store. On
		// Windows, Badger's value log can require truncation after Kill,
		// which is not an admissible operation for a read-only client.
		if runtime.GOOS == "windows" {
			configData["db"], err = json.Marshal(map[string]string{
				"type":       "bbolt",
				"dataSource": filepath.Join(stepPath, "stopped.db"),
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		configData["crl"] = json.RawMessage(`{"enabled":true}`)
		for key, addr := range map[string]string{"insecureAddress": addresses[2], "metricsAddress": addresses[3]} {
			configData[key], err = json.Marshal(addr)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	var authorityData map[string]json.RawMessage
	if err := json.Unmarshal(configData["authority"], &authorityData); err != nil {
		t.Fatal(err)
	}
	authorityData["x509Profile"] = json.RawMessage(`"classic"`)
	configData["authority"], err = json.Marshal(authorityData)
	if err != nil {
		t.Fatal(err)
	}
	configBytes, err = json.Marshal(configData)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, configBytes, 0600); err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(stepPath, "certs", "root_ca.crt")
	intermediateFile := filepath.Join(stepPath, "certs", "intermediate_ca.crt")
	rootPEM, err := os.ReadFile(rootFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("root certificate is invalid")
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
		}},
	}

	server := exec.Command(caBin, configFile, "--password-file="+passwordFile, "--initialize-local-store")
	server.Env = env
	var serverOutput bytes.Buffer
	server.Stdout = &serverOutput
	server.Stderr = &serverOutput
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() {
		_ = server.Process.Kill()
		_ = server.Wait()
	})
	t.Cleanup(stop)

	// Startup supervision bounds a stalled test; it is not a service SLO.
	deadline := time.Now().Add(30 * time.Second)
	for {
		response, err := client.Get(caURL + "/health")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("CA did not become healthy: %v; server output withheld (%d bytes)", err, serverOutput.Len())
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Log("real CA health: PASS")
	t.Cleanup(client.CloseIdleConnections)
	if withACME {
		intermediatePEM, err := os.ReadFile(intermediateFile)
		if err != nil {
			t.Fatal(err)
		}
		probeListeners(t, client, caURL, "https://"+acmeAddress, "http://"+addresses[2], "http://"+addresses[3], rootPEM, intermediatePEM)
		probeCLIOptions(t, env, stepBin, rootFile, rootPEM, caURL, "https://"+acmeAddress)
		probeRootBinding(t, env, stepBin, caURL, client, rootPEM)
		client.CloseIdleConnections()
		stop()
		probeOfflineStatus(t, env, stepBin, configFile, intermediatePEM, authorityData)
		before, err := os.ReadFile(configFile)
		if err != nil {
			t.Fatal(err)
		}
		expectModeError(t, env, stepBin, "administration unavailable", "ca", "provisioner", "remove", "baseline", "--ca-url="+caURL, "--root="+rootFile)
		if after, err := os.ReadFile(configFile); err != nil || !bytes.Equal(before, after) {
			t.Fatal("remote failure changed local provisioners")
		}
		return
	}

	certFile := filepath.Join(dir, "leaf.crt")
	keyFile := filepath.Join(dir, "leaf.key")
	run(t, env, stepBin, "ca certificate",
		"ca", "certificate", "baseline.local", certFile, keyFile,
		"--ca-url="+caURL,
		"--root="+rootFile,
		"--issuer=baseline",
		"--provisioner-password-file="+passwordFile,
		"--password-file="+passwordFile,
	)
	original := verifyCertificate(t, certFile, rootFile, intermediateFile)
	t.Log("CA+CLI issuance and chain verification: PASS")

	run(t, env, stepBin, "ca renew",
		"ca", "renew", certFile, keyFile,
		"--ca-url="+caURL,
		"--root="+rootFile,
		"--password-file="+passwordFile,
		"--force",
	)
	renewed := verifyCertificate(t, certFile, rootFile, intermediateFile)
	if renewed.SerialNumber.Cmp(original.SerialNumber) == 0 {
		t.Fatal("renewal did not change certificate serial number")
	}
	t.Log("CA+CLI renewal: PASS")

	rekeyCert := filepath.Join(dir, "rekey.crt")
	rekeyKey := filepath.Join(dir, "rekey.key")
	run(t, env, stepBin, "ca rekey",
		"ca", "rekey", certFile, keyFile,
		"--out-cert="+rekeyCert,
		"--out-key="+rekeyKey,
		"--ca-url="+caURL,
		"--root="+rootFile,
		"--password-file="+passwordFile,
		"--force",
	)
	rekeyed := verifyCertificate(t, rekeyCert, rootFile, intermediateFile)
	if bytes.Equal(rekeyed.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo) {
		t.Fatal("rekey did not change the public key")
	}
	t.Log("CA+CLI rekey: PASS")

	serial := rekeyed.SerialNumber.String()
	if status := revokeStatus(t, client, caURL, serial, "", true); status != http.StatusBadRequest {
		t.Fatalf("revocation without credential returned HTTP %d, want 400", status)
	}
	if status := revokeStatus(t, client, caURL, serial, "invalid.jwt.token", true); status != http.StatusUnauthorized {
		t.Fatalf("revocation with invalid credential returned HTTP %d, want 401", status)
	}
	wrongSerialToken := revokeToken(t, env, stepBin, serial, passwordFile, caURL, rootFile)
	if status := revokeStatus(t, client, caURL, renewed.SerialNumber.String(), wrongSerialToken, true); status != http.StatusForbidden {
		t.Fatalf("revocation with mismatched serial returned HTTP %d, want 403", status)
	}
	if status := revokeStatus(t, client, caURL, serial, "", false); status != http.StatusNotImplemented {
		t.Fatalf("active revocation returned HTTP %d, want 501", status)
	}
	t.Log("real CA missing, invalid, mismatched and active revocation rejections: PASS")

	run(t, env, stepBin, "renew rekeyed certificate before revocation",
		"ca", "renew", rekeyCert, rekeyKey,
		"--ca-url="+caURL,
		"--root="+rootFile,
		"--password-file="+passwordFile,
		"--force",
	)
	preRevocation := verifyCertificate(t, rekeyCert, rootFile, intermediateFile)
	if preRevocation.SerialNumber.Cmp(rekeyed.SerialNumber) == 0 {
		t.Fatal("pre-revocation renewal did not change certificate serial number")
	}
	if !bytes.Equal(preRevocation.RawSubjectPublicKeyInfo, rekeyed.RawSubjectPublicKeyInfo) {
		t.Fatal("pre-revocation renewal changed public key")
	}
	t.Log("same rekeyed certificate renews before revocation: PASS")

	serial = preRevocation.SerialNumber.String()
	token := revokeToken(t, env, stepBin, serial, passwordFile, caURL, rootFile)
	if status := revokeStatus(t, client, caURL, serial, token, true); status != http.StatusOK {
		t.Fatalf("passive revoke returned HTTP %d, want 200", status)
	}
	t.Log("real CA passive revocation: PASS")
	revokedCertBefore, err := os.ReadFile(rekeyCert)
	if err != nil {
		t.Fatal(err)
	}
	revokedCertHash := sha256.Sum256(revokedCertBefore)
	runExpectFailure(t, env, stepBin, "renew revoked certificate", "lacked necessary authorization",
		"ca", "renew", rekeyCert, rekeyKey,
		"--ca-url="+caURL,
		"--root="+rootFile,
		"--password-file="+passwordFile,
		"--force",
	)
	revokedCertAfter, err := os.ReadFile(rekeyCert)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(revokedCertAfter) != revokedCertHash {
		t.Fatal("failed renewal changed the revoked certificate")
	}
	_ = server.Process.Kill()
	_ = server.Wait()
	if !strings.Contains(strings.ToLower(serverOutput.String()), "certificate has been revoked") {
		t.Fatal("server log does not identify revocation as renewal denial cause")
	}
	t.Log("real CA revoked certificate renewal rejection: PASS")
}

func revokeToken(t *testing.T, env []string, stepBin, serial, passwordFile, caURL, rootFile string) string {
	t.Helper()
	output := runSensitive(t, env, stepBin, "ca token revoke",
		"ca", "token", serial,
		"--revoke",
		"--issuer=baseline",
		"--provisioner-password-file="+passwordFile,
		"--ca-url="+caURL,
		"--root="+rootFile,
	)
	token := strings.TrimSpace(string(output))
	if token == "" || strings.Contains(token, "\n") {
		t.Fatal("revoke token output is invalid")
	}
	return token
}

func revokeStatus(t *testing.T, client *http.Client, caURL, serial, token string, passive bool) int {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"serial":     serial,
		"ott":        token,
		"reasonCode": 0,
		"passive":    passive,
	})
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Post(caURL+"/revoke", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	return response.StatusCode
}

func run(t *testing.T, env []string, binary, label string, args ...string) []byte {
	t.Helper()
	// This is a test supervision bound, not a performance expectation.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = env
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v; output withheld (%d bytes)", label, err, len(output))
	}
	return output
}

func runSensitive(t *testing.T, env []string, binary, label string, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = env
	var stderr bytes.Buffer
	command.Stderr = &stderr
	stdout, err := command.Output()
	if err != nil {
		t.Fatalf("%s failed: %v; output withheld", label, err)
	}
	return stdout
}

func runExpectFailure(t *testing.T, env []string, binary, label, cause string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = append(env, "STEPDEBUG=1")
	if output, err := command.CombinedOutput(); err == nil {
		t.Fatalf("%s unexpectedly succeeded; output withheld (%d bytes)", label, len(output))
	} else if ctx.Err() != nil {
		t.Fatalf("%s was interrupted: %v", label, ctx.Err())
	} else if !strings.Contains(strings.ToLower(string(output)), strings.ToLower(cause)) {
		t.Fatalf("%s failed without expected cause %q; output withheld (%d bytes)", label, cause, len(output))
	}
}

func verifyCertificate(t *testing.T, certFile, rootFile, intermediateFile string) *x509.Certificate {
	t.Helper()
	leaf := parseCertificate(t, certFile)
	root := parseCertificate(t, rootFile)
	intermediate := parseCertificate(t, intermediateFile)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermediate)
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       "baseline.local",
		Roots:         roots,
		Intermediates: intermediates,
	}); err != nil {
		t.Fatal(fmt.Errorf("certificate chain verification failed: %w", err))
	}
	return leaf
}

func parseCertificate(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("invalid PEM certificate at %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
