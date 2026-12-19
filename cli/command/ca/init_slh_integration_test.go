// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestSLHCLIInit(t *testing.T) {
	if testing.Short() {
		t.Skip("real CLI build and hierarchy integration")
	}
	workspace := t.TempDir()
	binary := filepath.Join(workspace, "bigfoot")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, "./cmd/bigfoot")
	build.Dir = filepath.Join("..", "..")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build real CLI: %v: %s", err, output)
	}
	for _, profile := range slhdsa.Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			stepPath := filepath.Join(t.TempDir(), "step")
			if err := os.MkdirAll(stepPath, 0o700); err != nil {
				t.Fatal(err)
			}
			password := make([]byte, 32)
			if _, err := rand.Read(password); err != nil {
				t.Fatal(err)
			}
			encodedPassword := make([]byte, hex.EncodedLen(len(password)))
			hex.Encode(encodedPassword, password)
			clear(password)
			passwordPath := filepath.Join(stepPath, "test-password")
			if err := os.WriteFile(passwordPath, encodedPassword, 0o600); err != nil {
				clear(encodedPassword)
				t.Fatal(err)
			}
			clear(encodedPassword)
			command := exec.Command(binary, "ca", "init",
				"--deployment-type=standalone",
				"--name=SLH test",
				"--dns=127.0.0.1",
				"--address=127.0.0.1:9000",
				"--acme-address=127.0.0.1:9001",
				"--acme-public-url=https://127.0.0.1:9001",
				"--provisioner=test-jwk",
				"--password-file="+passwordPath,
				"--x509-profile="+profile.String())
			command.Env = isolatedStepEnvironment(stepPath)
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("real CLI ca init: %v: %s", err, output)
			}
			rootDER := readSLHCLICertificate(t,
				filepath.Join(stepPath, "certs", "root_ca.crt"))
			issuerDER := readSLHCLICertificate(t,
				filepath.Join(stepPath, "certs", "intermediate_ca.crt"))
			options := composite.ChainOptions{
				Time: time.Now(),
				DERLimits: composite.DERLimits{
					MaxBytes:    1 << 20,
					MaxDepth:    32,
					MaxElements: 10000,
				},
				MaxCertificates: 2,
				MaxCRLs:         1,
				MaxPolicyWork:   10000,
				MaxNameWork:     10000,
			}
			if _, err := composite.VerifySLHIssuerChain(rootDER,
				[][]byte{issuerDER}, options); err != nil {
				t.Fatalf("CLI SLH hierarchy: %v", err)
			}
			for _, name := range []string{"root_ca_key", "intermediate_ca_key", "service_tls_key"} {
				encoded, err := os.ReadFile(filepath.Join(stepPath, "secrets", name))
				if err != nil {
					t.Fatal(err)
				}
				block, rest := pem.Decode(encoded)
				if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" ||
					len(bytes.TrimSpace(rest)) != 0 {
					t.Fatalf("%s is not one encrypted PKCS#8 key", name)
				}
			}
			serviceDER := readSLHCLICertificate(t,
				filepath.Join(stepPath, "certs", "service_tls.crt"))
			service, err := x509.ParseCertificate(serviceDER)
			if err != nil || service.PublicKeyAlgorithm != x509.Ed25519 ||
				service.VerifyHostname("127.0.0.1") != nil {
				t.Fatalf("service TLS identity is invalid: %v", err)
			}
			configBytes, err := os.ReadFile(filepath.Join(stepPath, "config", "ca.json"))
			if err != nil || !bytes.Contains(configBytes, []byte(profile.String())) {
				t.Fatalf("CA config omitted SLH profile: %v", err)
			}
			loaded, err := config.LoadConfiguration(filepath.Join(stepPath,
				"config", "ca.json"))
			if err != nil {
				t.Fatalf("load generated CA configuration: %v", err)
			}
			startupPassword, err := os.ReadFile(passwordPath)
			if err != nil {
				t.Fatal(err)
			}
			started, err := authority.New(loaded,
				authority.WithPassword(startupPassword))
			if err != nil {
				clear(startupPassword)
				t.Fatalf("start generated SLH CA: %v", err)
			}
			identity, err := started.GetTLSCertificate()
			if err != nil || identity.Leaf == nil ||
				identity.Leaf.PublicKeyAlgorithm != x509.Ed25519 {
				_ = started.Shutdown()
				clear(startupPassword)
				t.Fatalf("started service TLS identity: %v", err)
			}
			if err := started.Shutdown(); err != nil {
				clear(startupPassword)
				t.Fatalf("stop generated SLH CA: %v", err)
			}
			clear(startupPassword)
			if profile.ParameterSet() == slhdsa.SHA2_128s &&
				profile.Mode() == slhdsa.Pure {
				importPath := filepath.Join(t.TempDir(), "imported-step")
				if err := os.MkdirAll(importPath, 0o700); err != nil {
					t.Fatal(err)
				}
				importCommand := exec.Command(binary, "ca", "init",
					"--deployment-type=standalone",
					"--name=SLH imported test",
					"--dns=127.0.0.1",
					"--address=127.0.0.1:9000",
					"--acme-address=127.0.0.1:9001",
					"--acme-public-url=https://127.0.0.1:9001",
					"--provisioner=test-jwk",
					"--password-file="+passwordPath,
					"--key-password-file="+passwordPath,
					"--root="+filepath.Join(stepPath, "certs", "root_ca.crt"),
					"--key="+filepath.Join(stepPath, "secrets", "root_ca_key"),
					"--x509-profile="+profile.String())
				importCommand.Env = isolatedStepEnvironment(importPath)
				if output, err := importCommand.CombinedOutput(); err != nil {
					t.Fatalf("real CLI root import: %v: %s", err, output)
				}
				importedRoot := readSLHCLICertificate(t,
					filepath.Join(importPath, "certs", "root_ca.crt"))
				if !bytes.Equal(importedRoot, rootDER) {
					t.Fatal("imported root certificate changed")
				}
				if _, err := os.Stat(filepath.Join(importPath, "secrets", "root_ca_key")); !os.IsNotExist(err) {
					t.Fatalf("root key was copied during import: %v", err)
				}
				importedIssuer := readSLHCLICertificate(t,
					filepath.Join(importPath, "certs", "intermediate_ca.crt"))
				if _, err := composite.VerifySLHIssuerChain(rootDER,
					[][]byte{importedIssuer}, options); err != nil {
					t.Fatalf("imported root path invalid: %v", err)
				}
			}
		})
	}
}

func readSLHCLICertificate(t *testing.T, path string) []byte {
	t.Helper()
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("invalid certificate file %s", path)
	}
	return block.Bytes
}

func isolatedStepEnvironment(path string) []string {
	environment := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(name, "BIGFOOTPATH") {
			continue
		}
		environment = append(environment, entry)
	}
	return append(environment, "BIGFOOTPATH="+path)
}
