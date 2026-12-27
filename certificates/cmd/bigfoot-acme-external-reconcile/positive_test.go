// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	storage "github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
)

// This exercises publication of a real signed, durable response through the
// command handler, or a separately built command selected by the qualification
// harness. It does not emulate or qualify an external signing service.
func TestExternalReconcilePublishesDurableResult(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			configPath, source := maintenancetest.EmptyClassicV3OnDriver(t, driver)
			cfg, err := config.LoadConfiguration(configPath)
			if err != nil {
				t.Fatal(err)
			}
			result := prepareExternalResult(t, cfg)
			backupParent := t.TempDir()
			maintenancetest.PrivateDirectory(t, backupParent)
			if err := storage.CopyClosedFiles(t.Context(), driver, source,
				filepath.Join(backupParent, "authority.backup"), database.ClosedFileLimits{
					MaxFiles:       128,
					MaxBytes:       64 << 20,
					SingleFileName: "authority.db",
				}, io.Discard); err != nil {
				t.Fatal(err)
			}
			args := []string{"--config", configPath, "--order-id", result.OrderID, "--offline-confirmed"}
			if err := runExternalFixtureCommand(t, []string{"--config", configPath, "--order-id", "unknown", "--offline-confirmed"}); err == nil {
				t.Fatal("unknown order was reconciled")
			}
			var certificateID string
			for attempt := range 2 {
				if err := runExternalFixtureCommand(t, args); err != nil {
					t.Fatalf("command attempt %d: %v", attempt, err)
				}
				observed := verifyExternalPublication(t, cfg, result)
				if attempt == 0 {
					certificateID = observed
				} else if observed != certificateID {
					t.Fatal("repeating publication changed the certificate identity")
				}
			}
		})
	}
}

func runExternalFixtureCommand(t *testing.T, args []string) error {
	t.Helper()
	binary := os.Getenv("BIGFOOT_EXTERNAL_RECONCILE_BIN")
	if binary == "" {
		return run(t.Context(), args)
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("qualification command must use an absolute path")
	}
	output, err := exec.CommandContext(t.Context(), binary, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("reconciliation command: %w: %s", err, output)
	}
	return nil
}

func externalFixtureKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func prepareExternalResult(t *testing.T, cfg *config.Config) acme.ClassicExternalSignedResult {
	t.Helper()
	store, err := db.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	}()
	if err := store.PrepareAuthorityTables(); err != nil {
		t.Fatal(err)
	}
	adapter, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	accountKey := externalFixtureKey(t)
	account := &acme.Account{
		Key:             &jose.JSONWebKey{Key: accountKey.Public()},
		Status:          acme.StatusValid,
		ProvisionerID:   "provisioner",
		ProvisionerName: "Test CA",
	}
	if err := adapter.CreateAccount(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	identifier := acme.Identifier{Type: acme.DNS, Value: "offline.example.test"}
	authorization := &acme.Authorization{
		AccountID:  account.ID,
		Status:     acme.StatusValid,
		Identifier: identifier,
		ExpiresAt:  now.Add(time.Hour),
	}
	if err := adapter.CreateAuthorization(t.Context(), authorization); err != nil {
		t.Fatal(err)
	}
	order := &acme.Order{
		AccountID:        account.ID,
		ProvisionerID:    account.ProvisionerID,
		Status:           acme.StatusReady,
		ExpiresAt:        now.Add(time.Hour),
		Identifiers:      []acme.Identifier{identifier},
		AuthorizationIDs: []string{authorization.ID},
	}
	if err := adapter.CreateOrder(t.Context(), order); err != nil {
		t.Fatal(err)
	}
	issuerKey, subjectKey := externalFixtureKey(t), externalFixtureKey(t)
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Offline test issuer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(2 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, issuerKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{CommonName: identifier.Value}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  subject,
		DNSNames: []string{identifier.Value},
	}, subjectKey)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      subject,
		DNSNames:     []string{identifier.Value},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	operation, err := acmeNoSQL.NewClassicExternalOperationID()
	if err != nil {
		t.Fatal(err)
	}
	intent := acme.ClassicExternalFinalizationIntent{
		OrderID:       order.ID,
		AccountID:     account.ID,
		ProvisionerID: account.ProvisionerID,
		OperationID:   operation,
		CSRDER:        csr,
		TrustedRoots:  [][]byte{issuerDER},
	}
	_, digest, err := adapter.ReserveClassicExternalFinalization(t.Context(), intent)
	if err != nil {
		t.Fatal(err)
	}
	// Encode the documented immutable approval snapshot, then validate it with
	// the same parser used by signer-free reconciliation.
	approvedWire, err := json.Marshal(struct {
		NotBefore time.Time          `json:"notBefore"`
		NotAfter  time.Time          `json:"notAfter"`
		Subject   string             `json:"subject"`
		KeyUsage  x509.KeyUsage      `json:"keyUsage"`
		ExtUses   []x509.ExtKeyUsage `json:"extUses"`
		Policies  []string           `json:"policies"`
	}{
		NotBefore: leafTemplate.NotBefore,
		NotAfter:  leafTemplate.NotAfter,
		Subject:   subject.String(),
		KeyUsage:  leafTemplate.KeyUsage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.ParseExternalApprovedTemplate(approvedWire); err != nil {
		t.Fatal(err)
	}
	if err := adapter.BeginClassicExternalSigning(t.Context(), intent, digest, approvedWire); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.CreateCertificate(rand.Reader, leafTemplate, issuer, subjectKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	result := acme.ClassicExternalSignedResult{
		OrderID:             order.ID,
		AccountID:           account.ID,
		ProvisionerID:       account.ProvisionerID,
		OperationID:         operation,
		CSRHash:             sha256.Sum256(csr),
		IntentDigest:        digest,
		ChainDER:            [][]byte{leaf, issuerDER},
		CertificateDataJSON: []byte(`{"provisioner":{"id":"provisioner","name":"Test CA","type":"ACME"}}`),
	}
	if _, err := adapter.RecordClassicExternalSignedResult(t.Context(), result); err != nil {
		t.Fatal(err)
	}
	wrong := result
	wrong.CSRHash[0] ^= 1
	if _, err := adapter.RecordClassicExternalSignedResult(t.Context(), wrong); err == nil {
		t.Fatal("a different CSR replaced the durable response")
	}
	if _, err := store.GetCertificate("2"); err == nil {
		t.Fatal("fixture published the CA certificate before the command")
	}
	return result
}

func verifyExternalPublication(t *testing.T, cfg *config.Config, expected acme.ClassicExternalSignedResult) string {
	t.Helper()
	store, err := db.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	}()
	adapter, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	order, err := adapter.GetOrder(t.Context(), expected.OrderID)
	if err != nil || order == nil || order.Status != acme.StatusValid || order.CertificateID == "" {
		t.Fatalf("published order: %v", err)
	}
	certificate, err := adapter.GetCertificate(t.Context(), order.CertificateID)
	if err != nil || certificate == nil || !bytes.Equal(certificate.Leaf.Raw, expected.ChainDER[0]) ||
		len(certificate.Intermediates) != 1 || !bytes.Equal(certificate.Intermediates[0].Raw, expected.ChainDER[1]) ||
		certificate.AccountID != expected.AccountID || certificate.OrderID != expected.OrderID {
		t.Fatalf("ACME certificate differs from durable response: %v", err)
	}
	leaf, err := store.GetCertificate("2")
	if err != nil || leaf == nil || !bytes.Equal(leaf.Raw, expected.ChainDER[0]) {
		t.Fatalf("CA certificate differs from durable response: %v", err)
	}
	recovered, err := adapter.GetClassicExternalSignedResult(t.Context(), expected.OrderID)
	if err != nil || recovered.OperationID != expected.OperationID || recovered.CSRHash != expected.CSRHash ||
		recovered.IntentDigest != expected.IntentDigest || !bytes.Equal(recovered.CertificateDataJSON, expected.CertificateDataJSON) {
		t.Fatalf("durable attribution changed: %v", err)
	}
	return order.CertificateID
}
