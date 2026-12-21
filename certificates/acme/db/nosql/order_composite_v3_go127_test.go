//go:build go1.27

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/nosql"
)

func TestFinalizeCompositeV3WithRealAuthorityAndStore(t *testing.T) {
	ca, provider, profile := newCompositeOrderAuthority(t)
	ctx := t.Context()
	acmeDB, err := newMigratedACMEStore(t, ca.GetDatabase().(*db.DB).DB)
	if err != nil {
		t.Fatal(err)
	}
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	account := &acme.Account{
		Key:           &jose.JSONWebKey{Key: &accountKey.PublicKey},
		ProvisionerID: provider.GetID(),
		Status:        acme.StatusValid,
	}
	if err := acmeDB.CreateAccount(ctx, account); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	authorization := &acme.Authorization{
		AccountID:  account.ID,
		Status:     acme.StatusValid,
		Identifier: acme.Identifier{Type: acme.DNS, Value: "example.test"},
		ExpiresAt:  now.Add(time.Hour),
	}
	if err := acmeDB.CreateAuthorization(ctx, authorization); err != nil {
		t.Fatal(err)
	}
	const orderID = "composite-v3-order"
	putIndexedOrder(t, acmeDB, &dbOrder{
		ID:               orderID,
		AccountID:        account.ID,
		ProvisionerID:    provider.GetID(),
		Identifiers:      []acme.Identifier{authorization.Identifier},
		AuthorizationIDs: []string{authorization.ID},
		CreatedAt:        now,
		ExpiresAt:        authorization.ExpiresAt,
		Status:           acme.StatusReady,
	})
	load := func() *acme.Order {
		t.Helper()
		order, err := acmeDB.GetOrder(ctx, orderID)
		if err != nil {
			t.Fatal(err)
		}
		return order
	}
	key, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "example.test"},
		DNSNames: []string{"example.test"},
	}, key, composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000})
	if err != nil {
		t.Fatal(err)
	}
	request, err := casapi.ParseCompositeRequest(csrDER, profile, composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
	})
	if err != nil {
		t.Fatal(err)
	}
	typed, err := request.Composite()
	if err != nil {
		t.Fatal(err)
	}
	projection, err := typed.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	projection.PublicKey = typed.SubjectPublicKey()
	if err := load().FinalizeComposite(ctx, acmeDB, projection,
		casapi.X509Request{}, ca, provider); err == nil {
		t.Fatal("composite order accepted a missing signed request")
	}
	if order := load(); order.Status != acme.StatusReady || order.CertificateID != "" {
		t.Fatalf("refusal changed order: status=%s certificate=%q", order.Status, order.CertificateID)
	}
	if _, err := acmeDB.db.Get(classicFinalizationTable, []byte(orderID)); !nosql.IsErrNotFound(err) {
		t.Fatalf("refusal created signing intent: %v", err)
	}
	if err := load().FinalizeComposite(ctx, acmeDB, projection, request, ca, provider); err != nil {
		t.Fatal(err)
	}
	completed := load()
	if completed.Status != acme.StatusValid || completed.CertificateID == "" {
		t.Fatalf("composite order not published: status=%s certificate=%q", completed.Status, completed.CertificateID)
	}
	certificate, err := acmeDB.GetCertificate(ctx, completed.CertificateID)
	if err != nil {
		t.Fatal(err)
	}
	if certificate.AccountID != account.ID || certificate.OrderID != orderID || certificate.Leaf == nil ||
		len(certificate.Intermediates) != 1 {
		t.Fatal("certificate lost account, order, or leaf binding")
	}
	limits := composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
	}
	issued, err := composite.ParseCertificate(certificate.Leaf.Raw, limits)
	if err != nil || !bytes.Equal(issued.RawDER(), certificate.Leaf.Raw) {
		t.Fatalf("published composite leaf is invalid: %v", err)
	}
	issuer, err := composite.ParseCertificate(certificate.Intermediates[0].Raw, limits)
	if err != nil || issued.VerifySignature(issuer.SubjectPublicKey()) != nil {
		t.Fatalf("published composite chain signature is invalid: %v", err)
	}
	loaded, err := ca.GetDatabase().(db.CompositeCertificateStorer).GetCompositeCertificate(
		certificate.Leaf.SerialNumber.String(), profile, limits)
	if err != nil || !bytes.Equal(loaded.RawDER(), certificate.Leaf.Raw) {
		t.Fatalf("CA store lost exact composite DER: %v", err)
	}
}

func newCompositeOrderAuthority(t *testing.T) (*authority.Authority, *provisioner.ACME, composite.Profile) {
	t.Helper()
	profile := composite.MLDSA44Ed25519
	profileName, err := profile.Name()
	if err != nil {
		t.Fatal(err)
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(password) })
	rootKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, err := rootKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	rootDER, err := composite.CreateCertificate(caTemplate(1, "root"), nil, rootPublic, rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := composite.ParseCertificate(rootDER, limits)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeCertificate := func(name string, der []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	rootPath := writeCertificate("root.crt", rootDER)
	keyPath := filepath.Join(dir, "issuer.key")
	spki, err := localkey.CreateEncrypted(keyPath, profile, password)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := localkey.OpenEncrypted(keyPath, profile, spki, password)
	if err != nil {
		t.Fatal(err)
	}
	issuerDER, err := composite.CreateCertificateFromIssuer(
		caTemplate(2, "issuer"), root, issuerKey.PublicKey(), rootKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	issuerPath := writeCertificate("issuer.crt", issuerDER)
	provider := &provisioner.ACME{Name: "test", Type: "ACME"}
	ca, err := authority.NewEmbedded(authority.WithPassword(password), authority.WithConfig(&config.Config{
		SkipValidation: true,
		DB:             &db.Config{Type: nosql.BBoltDriver, DataSource: filepath.Join(dir, "ca.db")},
		CommonName:     "localhost", DNSNames: []string{"localhost"},
		Root: []string{rootPath}, IntermediateCert: issuerPath, IntermediateKey: keyPath,
		AuthorityConfig: &config.AuthConfig{
			X509Profile: profileName, Provisioners: provisioner.List{provider},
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
	return ca, provider, profile
}
