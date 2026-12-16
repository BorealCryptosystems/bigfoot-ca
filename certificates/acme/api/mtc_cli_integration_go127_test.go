// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// verifyMTCWithBigfootCLI uses the built CLI against the real ACME router
// running in the parent test. It is enabled only when the exact binary under
// qualification is supplied by BIGFOOT_MTC_CLI_BIN.
func verifyMTCWithBigfootCLI(t *testing.T, server *httptest.Server,
	accountKey *jose.JSONWebKey, accountURL, orderURL string,
	trust certificate.Trust, expectedDER []byte,
) {
	t.Helper()
	cliPath := os.Getenv("BIGFOOT_MTC_CLI_BIN")
	if cliPath == "" {
		t.Log("NOT RUN: set BIGFOOT_MTC_CLI_BIN to qualify CLI retrieval")
		return
	}
	dir := t.TempDir()
	rootPath := filepath.Join(dir, "tls-root.pem")
	policyPath := filepath.Join(dir, "trust.json")
	keyPath := filepath.Join(dir, "account-key.json")
	outputPath := filepath.Join(dir, "retrieved.pem")
	rootPEM := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	})
	policy, err := transport.EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	keyJSON, err := json.Marshal(accountKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyJSON)
	for _, file := range []struct {
		path string
		data []byte
	}{
		{rootPath, rootPEM},
		{policyPath, policy},
		{keyPath, keyJSON},
	} {
		if err := os.WriteFile(file.path, file.data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command(cliPath, "certificate", "retrieve-mtc",
		server.URL+"/acme/mtc-acme/directory", accountURL,
		keyPath, orderURL, outputPath,
		"--root", rootPath, "--trust-policy", policyPath)
	command.Env = append(os.Environ(),
		"BIGFOOTPATH="+filepath.Join(dir, "profile"))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("real Bigfoot CLI MTC retrieval: %v: %s", err, output)
	}
	retrieved, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	properties, remaining := pem.Decode(retrieved)
	leaf, _ := pem.Decode(remaining)
	if properties == nil || properties.Type != "CERTIFICATE PROPERTIES" ||
		leaf == nil || !bytes.Equal(leaf.Bytes, expectedDER) {
		t.Fatal("Bigfoot CLI did not retrieve the verified MTC certificate")
	}
}

func issueAndRetrieveMTCWithBigfootCLI(t *testing.T,
	server *httptest.Server, webroot, listenAddress string,
	accountKey *jose.JSONWebKey,
	csrDER []byte, trust certificate.Trust, afterIssue func(),
	afterRevoke func([]byte),
) {
	t.Helper()
	cliPath := os.Getenv("BIGFOOT_MTC_CLI_BIN")
	if cliPath == "" {
		t.Log("NOT RUN: set BIGFOOT_MTC_CLI_BIN to qualify CLI issuance")
		return
	}
	dir := t.TempDir()
	rootPath := filepath.Join(dir, "tls-root.pem")
	keyPath := filepath.Join(dir, "account-key.json")
	csrPath := filepath.Join(dir, "request.der")
	policyPath := filepath.Join(dir, "trust.json")
	receiptPath := filepath.Join(dir, "order.json")
	outputPath := filepath.Join(dir, "certificate.pem")
	rootPEM := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	})
	policy, err := transport.EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	keyJSON, err := json.Marshal(accountKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyJSON)
	for _, file := range []struct {
		path string
		data []byte
	}{
		{rootPath, rootPEM}, {keyPath, keyJSON},
		{csrPath, csrDER}, {policyPath, policy},
	} {
		if err := os.WriteFile(file.path, file.data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	profilePath := "BIGFOOTPATH=" + filepath.Join(dir, "profile")
	issueArgs := []string{"certificate", "issue-mtc",
		server.URL + "/acme/mtc-acme/directory", keyPath,
		csrPath, receiptPath, "--root", rootPath}
	if webroot != "" {
		issueArgs = append(issueArgs, "--webroot", webroot)
	} else {
		issueArgs = append(issueArgs, "--http-listen", listenAddress)
	}
	issue := exec.Command(cliPath, issueArgs...)
	issue.Env = append(os.Environ(), profilePath)
	if output, err := issue.CombinedOutput(); err != nil {
		t.Fatalf("real Bigfoot CLI MTC issuance: %v: %s", err, output)
	}
	receiptBytes, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		DirectoryURL string `json:"directoryURL"`
		AccountURL   string `json:"accountURL"`
		OrderURL     string `json:"orderURL"`
	}
	if err := json.Unmarshal(receiptBytes, &receipt); err != nil ||
		receipt.DirectoryURL != server.URL+"/acme/mtc-acme/directory" ||
		receipt.AccountURL == "" || receipt.OrderURL == "" {
		t.Fatalf("invalid MTC order receipt: %+v, %v", receipt, err)
	}
	afterIssue()
	retrieve := exec.Command(cliPath, "certificate", "retrieve-mtc",
		receipt.DirectoryURL, receipt.AccountURL, keyPath,
		receipt.OrderURL, outputPath, "--root", rootPath,
		"--trust-policy", policyPath)
	retrieve.Env = append(os.Environ(), profilePath)
	if output, err := retrieve.CombinedOutput(); err != nil {
		t.Fatalf("real Bigfoot CLI MTC recovery: %v: %s", err, output)
	}
	retrieved, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	properties, remaining := pem.Decode(retrieved)
	leaf, _ := pem.Decode(remaining)
	if properties == nil || properties.Type != "CERTIFICATE PROPERTIES" ||
		leaf == nil {
		t.Fatal("Bigfoot CLI did not retrieve an MTC certificate")
	}
	trust.Now = time.Now()
	if _, err := certificate.VerifyStandalone(leaf.Bytes, trust); err != nil {
		t.Fatalf("Bigfoot CLI issued certificate has invalid proof: %v", err)
	}
	if afterRevoke != nil {
		revoke := exec.Command(cliPath, "certificate", "revoke-mtc",
			receipt.DirectoryURL, receipt.AccountURL, keyPath, outputPath,
			"--root", rootPath, "--trust-policy", policyPath)
		revoke.Env = append(os.Environ(), profilePath)
		if output, err := revoke.CombinedOutput(); err != nil {
			t.Fatalf("real Bigfoot CLI MTC revocation: %v: %s", err, output)
		}
		afterRevoke(leaf.Bytes)
	}
}
