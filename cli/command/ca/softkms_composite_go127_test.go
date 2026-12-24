//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
)

// Only public material and the temporary test directory cross the process
// boundary. Passwords and fingerprints of encrypted keys stay in memory.
type softKMSRestart struct {
	Dir    string
	Issuer []byte
	Leaves [3][]byte
	CRL    []byte
}

// Inspect the complete secrets directory. Only the two encrypted issuer
// objects and the independent TLS key can exist there.
func softKMSKeyInventory(t *testing.T, dir string) [3][sha256.Size]byte {
	t.Helper()
	secrets := filepath.Join(dir, "authority", "secrets")
	names := []string{"root_ca_key", "intermediate_ca_key", "service_tls_key"}
	entries, err := os.ReadDir(secrets)
	if err != nil || len(entries) != len(names) {
		t.Fatal("unexpected private files")
	}
	var hashes [3][sha256.Size]byte
	for i, name := range names {
		path := filepath.Join(secrets, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
			t.Fatal("invalid key file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("cannot read encrypted object")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" || len(rest) != 0 || !bytes.Equal(data, pem.EncodeToMemory(block)) {
			t.Fatal("invalid encrypted object")
		}
		hashes[i] = sha256.Sum256(data)
		for j := 0; j < i; j++ {
			if hashes[i] == hashes[j] {
				t.Fatal("duplicate private object")
			}
		}
	}
	return hashes
}

const softKMSRestartEnv = "BIGFOOT_TEST_SOFTKMS_RESTART"
const softKMSRestartVerified = "verified complete SoftKMS restart"

func prepareSoftKMSRestart(t *testing.T, ca *nativeMatrixCA) *softKMSRestart {
	t.Helper()
	cfg := ca.cfg
	if cfg.KMS == nil || cfg.KMS.Type != apiv1.SoftKMS {
		t.Fatal("missing explicit SoftKMS selection")
	}
	ref, err := softkms.CompositeReference(filepath.Join(ca.dir, "authority", "secrets", "intermediate_ca_key"))
	if err != nil || ref != cfg.IntermediateKey {
		t.Fatal("wrong composite key reference")
	}
	cfg.CRL = &config.CRLConfig{
		Enabled:          true,
		GenerateOnRevoke: true,
		CacheDuration:    &provisioner.Duration{Duration: time.Hour},
		IDPurl:           "https://127.0.0.1:9000/1.0/crl",
	}
	if cfg.Password != "" {
		t.Fatal("unexpected password in configuration")
	}
	if err := cfg.Commit(); err != nil {
		t.Fatal(err)
	}
	original := softKMSKeyInventory(t, ca.dir)
	state := &softKMSRestart{Dir: ca.dir, Issuer: ca.issuer}
	// Registered before the server: LIFO cleanup closes the HTTP listeners
	// and authority first, leaving the fixture and password file available.
	t.Cleanup(func() {
		if t.Failed() {
			return
		}
		if softKMSKeyInventory(t, ca.dir) != original {
			t.Fatal("key inventory changed during service")
		}
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "-test.run=^TestSoftKMSCompositeLifecycleCLI$")
		cmd.Env = append(os.Environ(), softKMSRestartEnv+"=1")
		cmd.Stdin = bytes.NewReader(data)
		output, err := cmd.Output()
		if err != nil {
			t.Fatalf("fresh SoftKMS authority verification failed: %v", err)
		}
		// A successful test binary can also mean the selector matched no test.
		if !bytes.Contains(output, []byte(softKMSRestartVerified+"\n")) {
			t.Fatal("child process did not confirm the full restart check")
		}
		if softKMSKeyInventory(t, ca.dir) != original {
			t.Fatal("keys changed after process restart")
		}
		t.Log("fresh authority verified the three stored certificates, persisted and regenerated CRLs, and unchanged encrypted objects")
	})
	return state
}

func (s *softKMSRestart) verifyCRL(t *testing.T, der []byte) int64 {
	t.Helper()
	issuer, err := composite.ParseCompositeIssuer(s.Issuer, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	list, err := composite.ParseRevocationList(der, compositeCLILimits)
	if err != nil || list.VerifySignature(issuer.SubjectPublicKey()) != nil {
		t.Fatal("wrong CRL signature")
	}
	issued, err := composite.ParseMixedCertificate(s.Leaves[0], compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := list.Metadata()
	if err != nil || projection.Number == nil || !projection.Number.IsInt64() || len(projection.RevokedCertificateEntries) != 1 || projection.RevokedCertificateEntries[0].SerialNumber.Cmp(issued.SerialNumber) != 0 {
		t.Fatal("invalid CRL number or revoked serial")
	}
	return projection.Number.Int64()
}

func verifySoftKMSRestart(t *testing.T) {
	var state softKMSRestart
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&state); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfiguration(filepath.Join(state.Dir, "authority", "config", "ca.json"))
	if err != nil || cfg.KMS == nil || cfg.KMS.Type != apiv1.SoftKMS || cfg.DB == nil || cfg.DB.Type != "bbolt" {
		t.Fatal("configuration did not survive restart")
	}
	if !bytes.Equal(readSLHCLICertificate(t, cfg.IntermediateCert), state.Issuer) {
		t.Fatal("issuer changed")
	}
	// Startup creates a new CRL. Check the old one on disk first.
	previous, err := db.New(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	persisted, readErr := previous.(*db.DB).GetCRL()
	if err := previous.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if readErr != nil || !bytes.Equal(persisted.DER, state.CRL) {
		t.Fatal("CRL was not persisted")
	}
	number := state.verifyCRL(t, persisted.DER)
	password, err := os.ReadFile(filepath.Join(state.Dir, "password"))
	if err != nil {
		t.Fatal("cannot read test password")
	}
	defer clear(password)
	a, err := authority.New(cfg, authority.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := a.Shutdown(); err != nil {
			t.Error(err)
		}
	}()
	store := a.GetDatabase().(*db.DB)
	for i, der := range state.Leaves {
		leaf, err := composite.ParseMixedCertificate(der, compositeCLILimits)
		if err != nil {
			t.Fatal(err)
		}
		serial := leaf.SerialNumber.String()
		stored, err := store.GetCertificate(serial)
		if err != nil || !bytes.Equal(stored.Raw, der) || composite.CheckMixedIssuer(stored.Raw, state.Issuer, compositeCLILimits) != nil {
			t.Fatal("stored certificate changed")
		}
		if revoked, err := store.IsRevoked(serial); err != nil || revoked != (i == 0) {
			t.Fatal("incorrect revocation state")
		}
	}
	current, err := store.GetCRL()
	if err != nil || state.verifyCRL(t, current.DER) <= number {
		t.Fatal("startup did not sign a fresh CRL")
	}
}

func TestSoftKMSCompositeLifecycleCLI(t *testing.T) {
	if os.Getenv(softKMSRestartEnv) == "1" {
		verifySoftKMSRestart(t)
		if _, err := os.Stdout.WriteString(softKMSRestartVerified + "\n"); err != nil {
			t.Fatal(err)
		}
		return
	}
	binary := buildCompositeCLI(t, t.TempDir())
	for _, profile := range composite.Profiles() {
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			if !profile.Available() {
				if os.Getenv("BIGFOOT_REQUIRE_OPENSSL") == "1" || (profile != composite.MLDSA65BrainpoolP256 && profile != composite.MLDSA87BrainpoolP384) {
					t.Fatalf("missing profile %s", name)
				}
				t.Skip("Brainpool requires the OpenSSL backend")
			}
			const subject = "id-MLDSA44-Ed25519-SHA512"
			ca := newNativeCAWithProvider(t, binary, name, []string{subject}, "softkms")
			ca.restart.Leaves = ca.exercise(t, subject)
			crl, err := ca.database.Load().GetCRL()
			if err != nil {
				t.Fatal(err)
			}
			ca.restart.CRL = bytes.Clone(crl.DER)
			ca.restart.verifyCRL(t, ca.restart.CRL)
		})
	}
}
