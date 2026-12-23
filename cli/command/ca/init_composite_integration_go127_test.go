//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestCompositeCLIInitAndRestart(t *testing.T) {
	binary := buildCompositeCLI(t, t.TempDir())
	t.Run("capabilities", func(t *testing.T) {
		cmd := exec.CommandContext(t.Context(), binary, "capabilities")
		cmd.Env = isolatedStepEnvironment(t.TempDir())
		output, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		var expected bytes.Buffer
		if err := capability.WriteJSON(&expected); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(output, expected.Bytes()) {
			t.Fatal("CLI binary metadata differs from the local capability registry")
		}
	})
	for _, profile := range composite.Profiles() {
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			password := []byte(rand.Text())
			defer clear(password)
			pw := filepath.Join(dir, "ca.pass")
			if err := os.WriteFile(pw, password, 0600); err != nil {
				t.Fatal(err)
			}
			base := filepath.Join(dir, "ca")
			invoke := runCompositeCLI(t, binary, base)
			rootProfile := composite.MLDSA44Ed25519
			if profile == rootProfile {
				rootProfile = composite.MLDSA65P256
			}
			rootName, err := rootProfile.Name()
			if err != nil {
				t.Fatal(err)
			}
			err = invoke("init", "--root-x509-profile="+rootName, "--deployment-type=standalone", "--name=Example CA", "--dns=127.0.0.1",
				"--address=127.0.0.1:9000", "--acme-address=127.0.0.1:9001",
				"--acme-public-url=https://127.0.0.1:9001", "--provisioner=example-jwk", "--acme",
				"--password-file="+pw, "--x509-profile="+name)
			if !profile.Available() {
				if err == nil {
					t.Fatal("unavailable profile accepted")
				}
				t.Log("verified refusal of unavailable profile")
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(base, "config", "ca.json")
			policy := filepath.Join(dir, "signature.json")
			subject := composite.MLDSA65P256
			if profile == subject {
				subject = composite.MLDSA44Ed25519
			}
			allowed, err := subject.Name()
			if err != nil {
				t.Fatal(err)
			}
			verifyLocalCompositeSigning(t, binary, base, pw, name, allowed)
			data, err := json.Marshal(provisioner.SignaturePolicy{AllowedProfiles: []string{allowed}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(policy, data, 0600); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"example-jwk", "acme"} {
				if err := invoke("provisioner", "update", "--ca-config="+cfg, "--signature-policy="+policy, id); err != nil {
					t.Fatalf("configure %s: %v", id, err)
				}
			}
			for range 2 {
				loaded, err := config.LoadConfiguration(cfg)
				if err != nil {
					t.Fatal(err)
				}
				rootDER := readSLHCLICertificate(t, loaded.Root[0])
				issuerDER := readSLHCLICertificate(t, loaded.IntermediateCert)
				limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
				root, err := composite.ParseCertificate(rootDER, limits)
				if err != nil || root.SubjectPublicKey().Profile() != rootProfile || root.VerifySignature(root.SubjectPublicKey()) != nil {
					t.Fatal("generated root does not match the selected root profile")
				}
				issuer, err := composite.ParseCertificate(issuerDER, limits)
				if err != nil || issuer.SubjectPublicKey().Profile() != profile || issuer.VerifySignature(root.SubjectPublicKey()) != nil {
					t.Fatal("mixed issuer profile or signature is invalid")
				}
				a, err := authority.New(loaded, authority.WithPassword(password))
				if err != nil {
					t.Fatal(err)
				}
				identity, err := a.GetTLSCertificate()
				got, active := a.CompositeX509Profile()
				for _, id := range []string{"example-jwk", "acme"} {
					p, loadErr := a.LoadProvisionerByName(id)
					if loadErr != nil || !provisioner.AllowsCompositeSubject(p, profile, subject) || provisioner.AllowsCompositeSubject(p, profile, profile) {
						t.Errorf("wrong loaded policy for %s: %v", id, loadErr)
					}
				}
				if closeErr := a.Shutdown(); closeErr != nil {
					t.Fatal(closeErr)
				}
				if !active || got != name || err != nil || identity == nil || identity.Leaf == nil ||
					identity.Leaf.PublicKeyAlgorithm != x509.Ed25519 || identity.Leaf.VerifyHostname("127.0.0.1") != nil {
					t.Fatalf("incorrect issuer profile or TLS identity: %v", err)
				}
			}
		})
	}
}

func verifyLocalCompositeSigning(t *testing.T, binary, base, password, issuerName, subjectName string) {
	t.Helper()
	dir := t.TempDir()
	csrPath := filepath.Join(dir, "subject.csr")
	keyPath := filepath.Join(dir, "subject.key")
	issuerPath := filepath.Join(base, "certs", "intermediate_ca.crt")
	issuerKey := filepath.Join(base, "secrets", "intermediate_ca_key")
	rootPath := filepath.Join(base, "certs", "root_ca.crt")
	run := func(args ...string) ([]byte, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, append([]string{"certificate"}, args...)...)
		cmd.Env = isolatedStepEnvironment(base)
		return cmd.Output()
	}
	if _, err := run("create", "--csr", "--password-file="+password, "--kty="+subjectName,
		"host.example.invalid", csrPath, keyPath); err != nil {
		t.Fatalf("local create CSR: %v", err)
	}
	leafPEM, err := run("sign", "--password-file="+password, csrPath, issuerPath, issuerKey)
	if err != nil {
		t.Fatalf("local sign: %v", err)
	}
	leafPath := filepath.Join(dir, "leaf.crt")
	if err := os.WriteFile(leafPath, leafPEM, 0600); err != nil {
		t.Fatal(err)
	}
	chainPath := filepath.Join(dir, "chain.crt")
	if _, err := run("bundle", leafPath, issuerPath, chainPath); err != nil {
		t.Fatalf("local bundle: %v", err)
	}
	chain, err := os.ReadFile(chainPath)
	if err != nil {
		t.Fatal(err)
	}
	issuerPEM, err := os.ReadFile(issuerPath)
	if err != nil || !bytes.Equal(chain, append(leafPEM, issuerPEM...)) {
		t.Fatal("bundle changed leaf or issuer")
	}
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	leaf, err := composite.ParseCertificate(readSLHCLICertificate(t, leafPath), limits)
	if err != nil {
		t.Fatal(err)
	}
	leafIssuer, _ := leaf.Profile().Name()
	leafSubject, _ := leaf.SubjectPublicKey().Profile().Name()
	if leafSubject != subjectName || leafIssuer != issuerName {
		t.Fatal("offline issuance confused issuer and subject")
	}
	if _, err := run("bundle", leafPath, rootPath, filepath.Join(dir, "bad.crt")); err == nil {
		t.Fatal("bundle accepted the wrong issuer")
	}
	if _, err := run("sign", "--password-file="+password, csrPath, issuerPath, keyPath); err == nil {
		t.Fatal("accepted the wrong issuer key")
	}
	if _, err := run("sign", "--password-file="+password, "--profile=intermediate-ca", csrPath, issuerPath, issuerKey); err == nil {
		t.Fatal("accepted CA issuance below a path-length zero issuer")
	}
	if issuerName == "id-MLDSA44-Ed25519-SHA512" {
		// A CA must use its own key. Generate a distinct request rather than
		// reusing the leaf key in the positive intermediate test.
		intermediate := filepath.Join(dir, "intermediate.csr")
		if _, err := run("create", "--csr", "--password-file="+password, "--kty="+issuerName,
			"intermediate.example.invalid", intermediate, filepath.Join(dir, "intermediate.key")); err != nil {
			t.Fatal(err)
		}
		chain, err := run("sign", "--bundle", "--password-file="+password, "--profile=intermediate-ca",
			intermediate, rootPath, filepath.Join(base, "secrets", "root_ca_key"))
		if err != nil {
			t.Fatalf("local intermediate: %v", err)
		}
		block, rest := pem.Decode(chain)
		if block == nil || len(rest) == 0 {
			t.Fatal("missing bundled root")
		}
		issued, err := composite.ParseCertificate(block.Bytes, limits)
		if err != nil {
			t.Fatal(err)
		}
		parent, err := composite.ParseCertificate(readSLHCLICertificate(t, rootPath), limits)
		if err != nil || issued.VerifySignature(parent.SubjectPublicKey()) != nil {
			t.Fatal("intermediate not signed by the supplied root")
		}
		meta, err := issued.Metadata()
		if err != nil || !meta.IsCA || !meta.MaxPathLenZero || meta.KeyUsage&x509.KeyUsageCertSign == 0 {
			t.Fatal("invalid intermediate restrictions")
		}
	}
	request, err := os.ReadFile(csrPath)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(request)
	if block == nil || len(rest) != 0 || len(block.Bytes) == 0 {
		t.Fatal("missing composite CSR")
	}
	block.Bytes[len(block.Bytes)-1] ^= 1
	if err := os.WriteFile(csrPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := run("sign", "--password-file="+password, csrPath, issuerPath, issuerKey); err == nil {
		t.Fatal("accepted corrupt CSR")
	}
}
