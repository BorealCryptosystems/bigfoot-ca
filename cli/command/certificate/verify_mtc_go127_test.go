// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urfave/cli"

	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestVerifyMTCCommandWithRealStandaloneCertificate(t *testing.T) {
	caID := []byte{0x81, 0xfd, 0x59, 1}
	mirrorID := []byte{0x81, 0xfd, 0x59, 2}
	caPrivate, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorPrivate, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caName, _ := mtccert.Name(caID)
	mirrorName, _ := mtccert.Name(mirrorID)
	caSigner, err := cosign.NewSigner(caName, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	mirrorSigner, err := cosign.NewSigner(mirrorName, mirrorPrivate)
	if err != nil {
		t.Fatal(err)
	}
	public, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	limits := mtccert.DefaultLimits()
	template := &x509.Certificate{
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames:    []string{"example.test"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	entry, tbs, err := mtccert.BuildEntry(template, spki, caID, 1, 0, limits)
	if err != nil {
		t.Fatal(err)
	}
	hash := merkle.LeafHash(entry)
	origin, err := mtccert.LogOrigin(caID, 1)
	if err != nil {
		t.Fatal(err)
	}
	caSignature, err := caSigner.Sign(origin, 0, 0, 1, hash)
	if err != nil {
		t.Fatal(err)
	}
	mirrorSignature, err := mirrorSigner.Sign(origin, 0, 0, 1, hash)
	if err != nil {
		t.Fatal(err)
	}
	proof := merkle.Proof{
		Subtree: merkle.Interval{Start: 0, End: 1},
		Signatures: []merkle.Cosignature{
			{ID: caID, Signature: caSignature.Bytes},
			{ID: mirrorID, Signature: mirrorSignature.Bytes},
		},
	}
	der, err := mtccert.Assemble(tbs, proof, limits)
	if err != nil {
		t.Fatal(err)
	}
	trust := mtccert.Trust{
		Mode: mtccert.TrustDirectKey,
		CAID: caID, MirrorID: mirrorID, LogNumber: 1,
		CAPublic: caSigner.Public(), MirrorPublic: mirrorSigner.Public(),
		Now: now, Purpose: x509.ExtKeyUsageServerAuth,
		DNSName:    "example.test",
		Revocation: mtccert.RevocationByPolicyNotRequired,
		Limits:     limits,
	}
	policy, err := transport.EncodeTrustPolicy(trust, nil)
	if err != nil {
		t.Fatal(err)
	}
	properties, err := transport.CertificatePropertiesPEM(caID, nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle := append(bytes.Clone(properties), pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: der,
	})...)
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "trust.json")
	certPath := filepath.Join(dir, "certificate.pem")
	if err := os.WriteFile(policyPath, policy, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, bundle, 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("verify-mtc", flag.ContinueOnError)
	set.String("trust-policy", policyPath, "")
	set.Int64("max-policy-bytes", mtcDefaultPolicyMaxBytes, "")
	set.Int64("max-input-bytes", 0, "")
	if err := set.Parse([]string{certPath}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := verifyMTCAction(ctx); err != nil {
		t.Fatalf("real MTC CLI verification: %v", err)
	}
	retrievedPath := filepath.Join(dir, "retrieved.pem")
	if err := writeVerifiedMTCBundle(bundle, trust, retrievedPath); err != nil {
		t.Fatalf("write verified MTC certificate: %v", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{DNSNames: []string{"example.test"}},
		oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, err := pemutil.Serialize(oldPrivate,
		pemutil.WithPassword([]byte("test-password")))
	if err != nil {
		t.Fatal(err)
	}
	oldKeyPath := filepath.Join(dir, "previous-key.pem")
	passwordPath := filepath.Join(dir, "previous-password.txt")
	if err := os.WriteFile(oldKeyPath, pem.EncodeToMemory(keyBlock), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passwordPath, []byte("test-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cycleFlags := flag.NewFlagSet("issue-mtc", flag.ContinueOnError)
	cycleFlags.String("lifecycle-operation", "renew", "")
	cycleFlags.Duration("proof-lifetime", 120*time.Second, "")
	cycleFlags.String("previous-certificate", certPath, "")
	cycleFlags.String("previous-key", oldKeyPath, "")
	cycleFlags.String("previous-key-password-file", passwordPath, "")
	cycleFlags.String("trust-policy", policyPath, "")
	cycleFlags.String("representation", "standalone", "")
	cycleFlags.Int64("max-proof-bytes", 64<<10, "")
	cycleFlags.Int64("max-proof-header-bytes", 16<<10, "")
	cycleFlags.Int64("max-policy-bytes", mtcDefaultPolicyMaxBytes, "")
	cycleFlags.Int64("max-previous-key-bytes", mtcDefaultAccountKeyMaxBytes, "")
	cycleFlags.Int64("max-previous-certificate-bytes", 0, "")
	cycle := cli.NewContext(cli.NewApp(), cycleFlags, nil)
	prepared, err := readMTCIssueLifecycle(t.Context(), cycle, csr)
	if err != nil || prepared == nil || prepared.oldSigner == nil ||
		!bytes.Equal(prepared.previousDER, der) ||
		prepared.proofLifetime != 120*time.Second {
		t.Fatalf("real MTC CLI renew preflight: %v", err)
	}
	if err := cycleFlags.Set("proof-lifetime", "500ms"); err != nil {
		t.Fatal(err)
	}
	if _, err := readMTCIssueLifecycle(t.Context(), cycle, csr); err == nil {
		t.Fatal("MTC CLI accepted an unrepresentable proof lifetime")
	}
	if err := cycleFlags.Set("proof-lifetime", "60s"); err != nil {
		t.Fatal(err)
	}
	prepared, err = readMTCIssueLifecycle(t.Context(), cycle, csr)
	if err != nil || prepared == nil ||
		prepared.proofLifetime != 60*time.Second {
		t.Fatalf("configured MTC proof lifetime was lost: %v", err)
	}
	if err := cycleFlags.Set("lifecycle-operation", "rekey"); err != nil {
		t.Fatal(err)
	}
	if _, err := readMTCIssueLifecycle(t.Context(), cycle, csr); err == nil {
		t.Fatal("MTC CLI rekey accepted the unchanged subject key")
	}
	retrieved, err := os.ReadFile(retrievedPath)
	if err != nil || !bytes.Equal(retrieved, bundle) {
		t.Fatalf("retrieved MTC certificate differs from verified bundle: %v", err)
	}
	if err := writeVerifiedMTCBundle(bundle, trust, retrievedPath); err == nil {
		t.Fatal("existing MTC output was replaced")
	}
	wrongProperties, err := transport.CertificatePropertiesPEM(mirrorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrongBundle := append(bytes.Clone(wrongProperties), bundle[len(properties):]...)
	if err := os.WriteFile(certPath, wrongBundle, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyMTCAction(ctx); err == nil {
		t.Fatal("certificate with substituted trust anchor properties accepted")
	}
	tampered := bytes.Clone(der)
	tampered[len(tampered)-1] ^= 1
	tamperedBundle := append(bytes.Clone(properties), pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: tampered,
	})...)
	if err := os.WriteFile(certPath, tamperedBundle, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyMTCAction(ctx); err == nil {
		t.Fatal("certificate with modified proof accepted")
	}
	unverifiedPath := filepath.Join(dir, "unverified.pem")
	if err := writeVerifiedMTCBundle(tamperedBundle, trust, unverifiedPath); err == nil {
		t.Fatal("modified MTC proof was written")
	}
	if _, err := os.Stat(unverifiedPath); !os.IsNotExist(err) {
		t.Fatalf("unverified MTC output was created: %v", err)
	}
}
