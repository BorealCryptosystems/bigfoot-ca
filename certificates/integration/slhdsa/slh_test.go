// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package slhdsa

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestSLHRealCAProcessAndCLI(t *testing.T) {
	cliBin := os.Getenv("BIGFOOT_CLI_BIN")
	caBin := os.Getenv("BIGFOOT_CA_BIN")
	if cliBin == "" || caBin == "" {
		t.Skip("real Bigfoot CLI and CA binary paths are required")
	}
	for _, profile := range []string{
		"SLH-DSA-SHA2-128s",
		"HashSLH-DSA-SHA2-128s",
	} {
		t.Run(profile, func(t *testing.T) {
			testSLHRealCAProcessAndCLI(t, cliBin, caBin, profile)
		})
	}
}

func testSLHRealCAProcessAndCLI(t *testing.T, cliBin, caBin, profile string) {
	t.Helper()
	folder := t.TempDir()
	bigfootPath := filepath.Join(folder, "bigfoot")
	passwordBytes := make([]byte, 32)
	if _, err := rand.Read(passwordBytes); err != nil {
		t.Fatal(err)
	}
	password := make([]byte, hex.EncodedLen(len(passwordBytes)))
	hex.Encode(password, passwordBytes)
	clear(passwordBytes)
	defer clear(password)
	passwordPath := filepath.Join(folder, "password")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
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
	acmeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	acmeAddress := acmeListener.Addr().String()
	if err := acmeListener.Close(); err != nil {
		t.Fatal(err)
	}
	caURL := "https://" + address
	env := append(os.Environ(), "BIGFOOTPATH="+bigfootPath,
		"TEMP="+folder, "TMP="+folder)
	runSLHBinary(t, env, cliBin, "SLH ca init",
		"ca", "init", "--deployment-type=standalone",
		"--name=bigfoot-slh", "--dns=127.0.0.1",
		"--address="+address, "--acme-address="+acmeAddress,
		"--acme-public-url=https://"+acmeAddress,
		"--provisioner=slh-test",
		"--password-file="+passwordPath,
		"--provisioner-password-file="+passwordPath,
		"--x509-profile="+profile)
	configFile := filepath.Join(bigfootPath, "config", "ca.json")
	configuration, err := config.LoadConfiguration(configFile)
	if err != nil {
		t.Fatal(err)
	}
	authorityBytes := make([]byte, 16)
	if _, err := rand.Read(authorityBytes); err != nil {
		t.Fatal(err)
	}
	authorityID := hex.EncodeToString(authorityBytes)
	clear(authorityBytes)
	configuration.AuthorityConfig.AuthorityID = authorityID
	var provisionerID string
	for _, configured := range configuration.AuthorityConfig.Provisioners {
		if configured.GetName() == "slh-test" {
			provisionerID = configured.GetID()
			break
		}
	}
	if provisionerID == "" {
		t.Fatal("initialized JWK provisioner has no stable ID")
	}
	if err := configuration.Save(configFile); err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(bigfootPath, "certs", "root_ca.crt")
	issuerFile := filepath.Join(bigfootPath, "certs", "intermediate_ca.crt")
	serviceRootFile := filepath.Join(bigfootPath, "certs", "service_tls.crt")
	serviceRoot, err := os.ReadFile(serviceRootFile)
	if err != nil {
		t.Fatal(err)
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM(serviceRoot) {
		t.Fatal("service TLS root is invalid")
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    trust,
		}},
	}
	server := exec.Command(caBin, configFile, "--password-file="+passwordPath, "--initialize-local-store")
	server.Env = env
	var serverOutput bytes.Buffer
	server.Stdout = &serverOutput
	server.Stderr = &serverOutput
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if server.ProcessState != nil {
			return
		}
		if err := server.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("stop real CA: %v", err)
		}
		if err := server.Wait(); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Errorf("wait for real CA: %v", err)
			}
		}
		if server.ProcessState == nil {
			t.Error("real CA process remains active")
		}
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		response, requestErr := client.Get(caURL + "/health")
		if requestErr == nil {
			closeErr := response.Body.Close()
			if closeErr != nil {
				t.Fatal(closeErr)
			}
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("SLH CA did not become healthy; output withheld (%d bytes)",
				serverOutput.Len())
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Log("real Bigfoot CA health: PASS")
	leafFile := filepath.Join(folder, "leaf.crt")
	keyFile := filepath.Join(folder, "leaf.key")
	runSLHBinary(t, env, cliBin, "SLH ca certificate",
		"ca", "certificate", "leaf.example.invalid", leafFile, keyFile,
		"--ca-url="+caURL, "--root="+serviceRootFile,
		"--ca-root="+rootFile, "--issuer=slh-test",
		"--provisioner-password-file="+passwordPath,
		"--password-file="+passwordPath, "--kty="+profile)
	original := readSLHRealLeaf(t, rootFile, issuerFile, leafFile)
	t.Log("real Bigfoot CA SLH issuance: PASS")
	renewedFile := filepath.Join(folder, "renewed.crt")
	runSLHBinary(t, env, cliBin, "SLH ca renew",
		"ca", "renew", leafFile, keyFile,
		"--out="+renewedFile, "--ca-url="+caURL,
		"--root="+serviceRootFile, "--ca-root="+rootFile,
		"--authority-id="+authorityID,
		"--provisioner-id="+provisionerID,
		"--password-file="+passwordPath, "--force")
	renewed := readSLHRealLeaf(t, rootFile, issuerFile, renewedFile)
	if original.SerialNumber.Cmp(renewed.SerialNumber) == 0 ||
		!bytes.Equal(original.RawSubjectPublicKeyInfo,
			renewed.RawSubjectPublicKeyInfo) {
		t.Fatal("real CA renewal did not preserve key and replace serial")
	}
	t.Log("real Bigfoot CA SLH renewal: PASS")
	rekeyedFile := filepath.Join(folder, "rekeyed.crt")
	rekeyedKey := filepath.Join(folder, "rekeyed.key")
	runSLHBinary(t, env, cliBin, "SLH ca rekey",
		"ca", "rekey", renewedFile, keyFile,
		"--out-cert="+rekeyedFile, "--out-key="+rekeyedKey,
		"--ca-url="+caURL, "--root="+serviceRootFile,
		"--ca-root="+rootFile,
		"--authority-id="+authorityID,
		"--provisioner-id="+provisionerID,
		"--password-file="+passwordPath,
		"--force")
	rekeyed := readSLHRealLeaf(t, rootFile, issuerFile, rekeyedFile)
	if bytes.Equal(renewed.RawSubjectPublicKeyInfo,
		rekeyed.RawSubjectPublicKeyInfo) {
		t.Fatal("real CA rekey did not change subject key")
	}
	t.Log("real Bigfoot CA SLH rekey: PASS")
}

func readSLHRealLeaf(t *testing.T, rootFile, issuerFile, leafFile string) *x509.Certificate {
	t.Helper()
	readCertificate := func(path string) ([]byte, *x509.Certificate, []byte) {
		t.Helper()
		encoded, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		block, trailing := pem.Decode(encoded)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("invalid certificate PEM at %s", filepath.Base(path))
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return block.Bytes, parsed, trailing
	}
	rootDER, _, rootTrailing := readCertificate(rootFile)
	issuerDER, _, issuerTrailing := readCertificate(issuerFile)
	leafDER, leaf, trailing := readCertificate(leafFile)
	if len(bytes.TrimSpace(rootTrailing)) != 0 ||
		len(bytes.TrimSpace(issuerTrailing)) != 0 {
		t.Fatal("CA root or issuer file contains extra PEM blocks")
	}
	for _, expected := range [][]byte{issuerDER, rootDER} {
		if len(bytes.TrimSpace(trailing)) == 0 {
			break
		}
		block, rest := pem.Decode(trailing)
		if block == nil || block.Type != "CERTIFICATE" ||
			!bytes.Equal(block.Bytes, expected) {
			t.Fatal("issued chain contains an unexpected PEM block")
		}
		trailing = rest
	}
	if len(bytes.TrimSpace(trailing)) != 0 {
		t.Fatal("issued chain contains extra PEM data")
	}
	options := composite.ChainOptions{
		Time:    time.Now(),
		Purpose: x509.ExtKeyUsageServerAuth,
		DERLimits: composite.DERLimits{
			MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
		},
		MaxCertificates: 3,
		MaxCRLs:         2,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	if _, err := composite.VerifySLHChainWithoutRevocation(rootDER,
		[][]byte{issuerDER, leafDER}, options); err != nil {
		t.Fatalf("real CA SLH chain invalid: %v", err)
	}
	return leaf
}

func runSLHBinary(t *testing.T, env []string, binary, label string,
	args ...string,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = env
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v; output withheld (%d bytes)",
			label, err, len(output))
	}
}
