// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func verifyRelativeMTCWithBigfootCLI(t *testing.T, acmeServer *httptest.Server,
	accountKey *jose.JSONWebKey, accountURL, orderURL string,
	trust certificate.Trust, caID []byte, journal *ledger.Journal,
	replica *mirror.Replica, expectedDER []byte,
) {
	t.Helper()
	cliPath := os.Getenv("BIGFOOT_MTC_CLI_BIN")
	if cliPath == "" {
		t.Log("NOT RUN: set BIGFOOT_MTC_CLI_BIN to qualify relative CLI retrieval")
		return
	}
	dir := t.TempDir()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(2 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	clientRootDER, err := x509.CreateCertificate(rand.Reader,
		rootTemplate, rootTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	clientRoot, err := x509.ParseCertificate(clientRootDER)
	if err != nil {
		t.Fatal(err)
	}
	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader,
		clientTemplate, clientRoot, clientPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	readHandler, err := transport.NewPrivateC2SPDistributionHandler(
		replica, journal, caID, trust.LogNumber,
		[][32]byte{sha256.Sum256(clientDER)}, transport.DistributionLimits{
			MaxResponseBytes: 64 << 10, MaxConcurrent: 2,
			MaxActiveLandmarks: 8,
		})
	if err != nil {
		t.Fatal(err)
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(clientRoot)
	readServer := httptest.NewUnstartedServer(readHandler)
	readServer.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots,
	}
	readServer.StartTLS()
	defer readServer.Close()
	policy, err := transport.EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	accountJSON, err := json.Marshal(accountKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(accountJSON)
	clientKeyDER, err := x509.MarshalPKCS8PrivateKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(clientKeyDER)
	clientCertPEM := append(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: clientDER,
	}), pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: clientRootDER,
	})...)
	files := []struct {
		name string
		data []byte
	}{
		{"policy.json", policy}, {"account-key.json", accountJSON},
		{"acme-root.pem", pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: acmeServer.Certificate().Raw,
		})},
		{"distribution-root.pem", pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: readServer.Certificate().Raw,
		})},
		{"distribution-client.pem", clientCertPEM},
		{"distribution-client-key.pem", pem.EncodeToMemory(&pem.Block{
			Type: "PRIVATE KEY", Bytes: clientKeyDER,
		})},
	}
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(dir, file.name), file.data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	profile := "BIGFOOTPATH=" + filepath.Join(dir, "profile")
	configState := filepath.Join(dir, "trust-config.db")
	anchorState := filepath.Join(dir, "trust-anchor.db")
	digest := sha256.Sum256(policy)
	bootstrap := exec.Command(cliPath, "certificate", "bootstrap-mtc-trust",
		filepath.Join(dir, "policy.json"), configState, anchorState,
		"--policy-version", "1", "--policy-sha256", hex.EncodeToString(digest[:]))
	bootstrap.Env = append(os.Environ(), profile)
	if output, err := bootstrap.CombinedOutput(); err != nil {
		t.Fatalf("real Bigfoot CLI MTC trust bootstrap: %v: %s", err, output)
	}
	outputPath := filepath.Join(dir, "relative.pem")
	retrieve := exec.Command(cliPath, "certificate", "retrieve-mtc",
		acmeServer.URL+"/acme/mtc-acme/directory", accountURL,
		filepath.Join(dir, "account-key.json"), orderURL, outputPath,
		"--root", filepath.Join(dir, "acme-root.pem"),
		"--trust-policy", filepath.Join(dir, "policy.json"),
		"--representation", "landmark-relative",
		"--trust-state-config", configState,
		"--trust-state-anchor", anchorState,
		"--distribution-url", readServer.URL,
		"--distribution-root", filepath.Join(dir, "distribution-root.pem"),
		"--distribution-client-cert", filepath.Join(dir, "distribution-client.pem"),
		"--distribution-client-key", filepath.Join(dir, "distribution-client-key.pem"),
		"--distribution-timeout", "5s", "--max-checkpoint-age", "1h",
		"--max-future-skew", "1m", "--max-checkpoint-bytes", "65536",
		"--max-landmark-bytes", "65536", "--max-active-landmarks", "8",
		"--max-tile-requests", "32")
	retrieve.Env = append(os.Environ(), profile)
	if output, err := retrieve.CombinedOutput(); err != nil {
		t.Fatalf("real Bigfoot CLI relative MTC retrieval: %v: %s", err, output)
	}
	encoded, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	properties, rest := pem.Decode(encoded)
	leaf, _ := pem.Decode(rest)
	if properties == nil || properties.Type != "CERTIFICATE PROPERTIES" ||
		leaf == nil || !bytes.Equal(leaf.Bytes, expectedDER) {
		t.Fatal("Bigfoot CLI did not store the verified relative MTC certificate")
	}
	if err := os.Remove(anchorState); err != nil {
		t.Fatal(err)
	}
	failedOutput := filepath.Join(dir, "untrusted-relative.pem")
	failedArgs := append([]string(nil), retrieve.Args[1:]...)
	failedArgs[6] = failedOutput
	withoutAnchor := exec.Command(cliPath, failedArgs...)
	withoutAnchor.Env = append(os.Environ(), profile)
	if output, err := withoutAnchor.CombinedOutput(); err == nil {
		t.Fatalf("relative retrieval accepted missing trust anchor state: %s", output)
	}
	if _, err := os.Stat(failedOutput); !os.IsNotExist(err) {
		t.Fatalf("relative retrieval wrote output without anchor state: %v", err)
	}
}
