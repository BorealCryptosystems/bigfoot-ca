// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// TestSQLMixedSignatureHTTPSLifecycle exercises both dispatch directions on
// the real ACME routes, sharing a validation-only SQL store with the CA.
func TestSQLMixedSignatureHTTPSLifecycle(t *testing.T) {
	if os.Getenv("BIGFOOT_TEST_ACME_POP_DISPOSABLE") != "1" {
		t.Skip("requires disposable initialized SQL stores")
	}
	for _, driver := range []string{"postgresql", "mysql"} {
		for _, profile := range []composite.Profile{composite.MLDSA44Ed25519, composite.MLDSA65P256, composite.MLDSA87P384} {
			name, err := profile.Name()
			if err != nil {
				t.Fatal(err)
			}
			t.Run(driver+"/"+name+"/composite-issuer", func(t *testing.T) { testMixedSignatureHTTP(t, driver, profile, true) })
			t.Run(driver+"/"+name+"/composite-subject", func(t *testing.T) { testMixedSignatureHTTP(t, driver, profile, false) })
		}
	}
}

func testMixedSignatureHTTP(t *testing.T, driver string, profile composite.Profile, pairedIssuer bool) {
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	request := &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	var csrDER []byte
	subjectName, err := profile.Name()
	if err != nil {
		t.Fatal(err)
	}
	if pairedIssuer {
		subjectName = "Ed25519"
		_, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		defer clear(key)
		csrDER, err = x509.CreateCertificateRequest(rand.Reader, request, key)
	} else {
		key, e := composite.Generate(profile)
		if e != nil {
			t.Fatal(e)
		}
		defer key.Destroy()
		csrDER, err = composite.CreateCertificateRequest(request, key, limits)
	}
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfiguration("../../ca/testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := filepath.Abs("../../ca/testdata/secrets")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Root = []string{filepath.Join(secrets, "root_ca.crt")}
	cfg.IntermediateCert = filepath.Join(secrets, "intermediate_ca.crt")
	cfg.IntermediateKey = filepath.Join(secrets, "intermediate_ca_key")
	cfg.FederatedRoots = []string{filepath.Join(secrets, "federated_ca.crt")}

	provider := poPIssuanceProvisioner(mlkem.MLKEM512)
	provider.SignaturePolicy = &provisioner.SignaturePolicy{AllowedProfiles: []string{subjectName}}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, provider)
	authStore, err := db.New(sqlPoPTestConfig(t, driver, cfg))
	if err != nil {
		t.Fatal("cannot open disposable SQL authority database")
	}
	t.Cleanup(func() {
		if err := authStore.Shutdown(); err != nil {
			t.Errorf("shutdown SQL authority: %v", err)
		}
	})
	options := []authority.Option{authority.WithDatabase(authStore)}
	if pairedIssuer {
		options = append(options, configureCompositeTestIssuer(t, cfg, t.TempDir(), profile))
	}
	authorityInstance, err := authority.New(cfg, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authorityInstance.CloseForReload)
	store, ok := authStore.(*db.DB)
	if !ok || !store.ACMETransactionalSQL() || !store.SQLSchemaValidationOnly() {
		t.Fatal("expected shared validation-only SQL store")
	}
	acmeDB, err := acmeNoSQL.New(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := acmeNoSQL.CheckOrderV3Marker(store); err != nil {
		t.Fatal(err)
	}
	if err := acmeDB.StartClassicSQLFinalizer(context.Background(), "bigfoot-ca"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := acmeDB.StopClassicSQLFinalizer(context.Background()); err != nil {
			t.Error(err)
		}
	})
	base := authority.NewContext(context.Background(), authorityInstance)
	base = acme.NewContext(base, acmeDB, acme.NewClient(), acme.NewLinker("", "acme"), nil)
	router := chi.NewRouter()
	router.Route("/acme", func(r chi.Router) { Route(r) })
	server := httptest.NewUnstartedServer(router)
	server.Config.BaseContext = func(net.Listener) context.Context { return base }
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	endpoint := server.URL + "/acme/pop-acme"
	nonceURL := endpoint + "/new-nonce"
	accountKey, err := jose.GenerateJWK("EC", "P-256", jose.ES256,
		"sig", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	accountResponse := signedMTCRequest(t, client, accountKey,
		nonceURL, "", endpoint+"/new-account",
		[]byte(`{"termsOfServiceAgreed":true}`), "")
	accountLocation := accountResponse.Header.Get("Location")
	_, _ = io.Copy(io.Discard, accountResponse.Body)
	accountResponse.Body.Close()
	if accountResponse.StatusCode != http.StatusCreated || accountLocation == "" {
		t.Fatalf("account creation: %d, %q",
			accountResponse.StatusCode, accountLocation)
	}

	orderID, bundle := runClassicHTTPOrder(t, client, accountKey, nonceURL, accountLocation, endpoint, csrDER)
	recovered, err := acmeDB.GetClassicSignedResult(t.Context(), orderID)
	if err != nil {
		t.Fatal(err)
	}
	csr, ok := recovered.CSR.(acme.ClassicMixedCSR)
	if !ok || !bytes.Equal(csr.DER, csrDER) || len(recovered.ChainDER) != 2 ||
		acme.ValidateClassicSQLRecoveredResult(recovered) != nil {
		t.Fatal("unexpected signed SQL receipt or CSR")
	}
	for _, der := range recovered.ChainDER {
		block, rest := pem.Decode(bundle)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, der) {
			t.Fatal("ACME download differs from persisted SQL receipt")
		}
		bundle = rest
	}
	if len(bytes.TrimSpace(bundle)) != 0 {
		t.Fatal("unexpected trailing ACME certificate data")
	}
	readCertificate := func(path string) []byte {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatal("invalid configured CA")
		}
		return block.Bytes
	}
	issuer, leaf := recovered.ChainDER[1], recovered.ChainDER[0]
	if !bytes.Equal(issuer, readCertificate(cfg.IntermediateCert)) {
		t.Fatal("unexpected active issuer")
	}
	opts := composite.ChainOptions{Time: time.Now(), Purpose: x509.ExtKeyUsageServerAuth, DERLimits: limits,
		MaxCertificates: 3, MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000}
	path := [][]byte{issuer, leaf}
	chain, err := composite.VerifyMixedChainWithoutRevocation(readCertificate(cfg.Root[0]), path, opts)
	if err != nil || len(chain) != 3 || chain[2].VerifyHostname("127.0.0.1") != nil {
		t.Fatalf("invalid downloaded path: %v", err)
	}
	if _, err := composite.VerifyMixedChainWithoutRevocation(readCertificate(cfg.FederatedRoots[0]), path, opts); err == nil {
		t.Fatal("foreign anchor accepted")
	}
	index := 2
	if pairedIssuer {
		index = 1
	}
	pub, ok := chain[index].PublicKey.(*composite.PublicKey)
	if !ok || pub.Profile() != profile {
		t.Fatal("unexpected composite profile")
	}
}
