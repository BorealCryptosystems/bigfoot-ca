// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package nosql

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/smallstep/nosql"
)

func TestFinalizeRejectsProfileBeforeReservation(t *testing.T) {
	ca, provider := newMLDSAOrderAuthority(t)
	classic, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongSet, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	correct, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	request := func(key crypto.Signer) *x509.CertificateRequest {
		t.Helper()
		csr, err := x509util.CreateCertificateRequest("example.test", []string{"example.test"}, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := csr.CheckSignature(); err != nil {
			t.Fatal(err)
		}
		return csr
	}
	ctx := t.Context()
	db, err := newMigratedACMEStore(t, ca.GetDatabase().(*db.DB).DB)
	if err != nil {
		t.Fatal(err)
	}
	accountKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	account := &acme.Account{
		Key:           &jose.JSONWebKey{Key: accountKey.Public()},
		ProvisionerID: provider.GetID(),
		Status:        acme.StatusValid,
	}
	if err := db.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	az := &acme.Authorization{
		AccountID:  account.ID,
		Status:     acme.StatusValid,
		Identifier: acme.Identifier{Type: acme.DNS, Value: "example.test"},
		ExpiresAt:  now.Add(time.Hour),
	}
	if err := db.CreateAuthorization(ctx, az); err != nil {
		t.Fatal(err)
	}
	const id = "profile-order"
	putIndexedOrder(t, db, &dbOrder{
		ID:               id,
		AccountID:        az.AccountID,
		ProvisionerID:    provider.GetID(),
		Identifiers:      []acme.Identifier{az.Identifier},
		AuthorizationIDs: []string{az.ID},
		CreatedAt:        now,
		ExpiresAt:        az.ExpiresAt,
		Status:           acme.StatusReady,
	})
	load := func() *acme.Order {
		t.Helper()
		order, err := db.GetOrder(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return order
	}
	for _, key := range []crypto.Signer{classic, wrongSet} {
		err := load().Finalize(ctx, db, request(key), ca, provider)
		var problem *acme.Error
		if !errors.As(err, &problem) || problem.StatusCode() != http.StatusBadRequest ||
			problem.Type != "urn:ietf:params:acme:error:badCSR" {
			t.Fatalf("incompatible CSR %T returned %v", key, err)
		}
		order := load()
		if order.Status != acme.StatusReady || order.CertificateID != "" || order.Error != nil {
			t.Fatalf("order changed after refusal: status=%s", order.Status)
		}
		if _, err := db.db.Get(classicFinalizationTable, []byte(id)); !nosql.IsErrNotFound(err) {
			t.Fatalf("expected no signing intent, got %v", err)
		}
	}
	if err := load().Finalize(ctx, db, request(correct), ca, provider); err != nil {
		t.Fatal(err)
	}
	if order := load(); order.Status != acme.StatusValid || order.CertificateID == "" {
		t.Fatalf("corrected CSR did not complete the order: status=%s", order.Status)
	}
}

func newMLDSAOrderAuthority(t *testing.T) (*authority.Authority, *provisioner.ACME) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test issuer"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writePEM := func(name, kind string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	issuer := writePEM("issuer.crt", "CERTIFICATE", der)
	provider := &provisioner.ACME{
		Name: "test",
		Type: "ACME",
	}
	ca, err := authority.NewEmbedded(authority.WithConfig(&config.Config{
		SkipValidation: true,
		DB: &db.Config{
			Type:       nosql.BBoltDriver,
			DataSource: filepath.Join(dir, "ca.db"),
		},
		CommonName:       "localhost",
		DNSNames:         []string{"localhost"},
		Root:             []string{issuer},
		IntermediateCert: issuer,
		IntermediateKey:  writePEM("issuer.key", "PRIVATE KEY", keyDER),
		AuthorityConfig: &config.AuthConfig{
			X509Profile:  "ML-DSA-44",
			Provisioners: provisioner.List{provider},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ca.Shutdown(); err != nil {
			t.Error(err)
		}
	})
	return ca, provider
}
