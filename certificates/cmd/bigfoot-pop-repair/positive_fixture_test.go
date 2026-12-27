// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

// Prepare a real proof and policy decision, then stop at the reservation
// callback before SoftCAS can sign. Only public interfaces and nosql are used.
func prepareReservedPoP(t *testing.T, cfg *config.Config) string {
	t.Helper()
	store, err := authoritydb.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	}()
	adapter, err := acmedb.New(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.ConfigurePoP(cfg.ACMEPoP.MaxActiveOrders,
		cfg.ACMEPoP.MaxActivePerAccount, cfg.ACMEPoP.MaxStoredOrderBytes); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReconcilePoP(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	p := &provisioner.ACME{
		Name: "repair-acme", Type: "ACME",
		KEMEnrollment: &provisioner.KEMEnrollment{
			AllowedMethods: []string{"acme-pop-01"}, DefaultMethod: "acme-pop-01",
			RequireCryptographicProof: true,
		},
		KEMPolicy: &provisioner.KEMPolicy{AllowedProfiles: []string{string(mlkem.MLKEM512)}},
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	issuerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "repair fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate,
		&issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	// The tool's minimal configuration has no signer. The fixture's signer is
	// in memory only and is closed before the offline command opens the store.
	issuerConfig := *cfg
	issuerAuth := *cfg.AuthorityConfig
	issuerAuth.Provisioners = provisioner.List{p}
	issuerConfig.AuthorityConfig = &issuerAuth
	a, err := authority.NewEmbedded(authority.WithConfig(&issuerConfig),
		authority.WithDatabase(store), authority.WithX509RootCerts(issuer),
		authority.WithX509Signer(issuer, issuerKey))
	if err != nil {
		t.Fatal(err)
	}
	defer a.CloseForReload()
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	account := &acme.Account{
		Key: &jose.JSONWebKey{Key: &accountKey.PublicKey}, Status: acme.StatusValid,
		ProvisionerID: p.GetID(), ProvisionerName: p.GetName(),
	}
	if err := adapter.CreateAccount(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	keyID, err := acme.KeyToID(account.Key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := mlkem.Generate(mlkem.MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer private.Destroy()
	public, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := mlkem.MarshalSPKI(public)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"identifiers":[{"type":"dns","value":"repair.example.test"},{"type":"pop","value":""}]}`)
	challenge, err := popkem.NewChallenge(public, payload)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := popkem.ClientProof(private, challenge.Ciphertext, payload)
	if err != nil {
		t.Fatal(err)
	}
	order := &acme.Order{
		AccountID: account.ID, ProvisionerID: account.ProvisionerID,
		Status: acme.StatusPending, ExpiresAt: now.Add(time.Hour),
		Identifiers: []acme.Identifier{{Type: acme.DNS, Value: "repair.example.test"}, {Type: acme.PoP}},
		PoP: &acme.PoPOrderBinding{
			AccountKeyID: keyID, AccountKeyGeneration: account.KeyGeneration,
			SubjectSPKI: spki, Profile: mlkem.MLKEM512,
			ProvisionerName: p.GetName(), OrderPayload: sha256.Sum256(payload),
		},
	}
	authzs := []*acme.Authorization{
		{
			AccountID: account.ID, Status: acme.StatusPending,
			Identifier: order.Identifiers[0], ExpiresAt: order.ExpiresAt,
			Challenges: []*acme.Challenge{{AccountID: account.ID, Type: acme.DNS01, Status: acme.StatusPending}},
		},
		{
			AccountID: account.ID, Status: acme.StatusPending,
			Identifier: order.Identifiers[1], ExpiresAt: order.ExpiresAt,
			Challenges: []*acme.Challenge{{
				AccountID: account.ID, Type: acme.POP01, Status: acme.StatusPending,
				Key:                 base64.RawURLEncoding.EncodeToString(spki),
				ChallengeCiphertext: base64.RawURLEncoding.EncodeToString(challenge.Ciphertext),
			}},
		},
	}
	if err := adapter.CreatePoPOrder(t.Context(), order, authzs, challenge.Verifier); err != nil {
		t.Fatal(err)
	}
	dns := *authzs[0].Challenges[0]
	dns.AuthorizationID = authzs[0].ID
	dns.Status = acme.StatusValid
	if err := adapter.UpdateChallenge(t.Context(), &dns); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.VerifyPoPChallenge(t.Context(), account, authzs[1].ID,
		authzs[1].Challenges[0].ID, proof); err != nil {
		t.Fatal(err)
	}
	token, err := adapter.BeginPoPFinalizer(t.Context(), order.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.EndPoPFinalizer(order.ID, token)
	signContext := provisioner.NewContextWithMethod(t.Context(), provisioner.SignMethod)
	signOptions, err := p.AuthorizeSign(signContext, "")
	if err != nil {
		t.Fatal(err)
	}
	templateData := x509util.NewTemplateData()
	templateData.SetCommonName("")
	templateData.SetSubjectAlternativeNames(x509util.SubjectAlternativeName{
		Type: x509util.DNSType, Value: "repair.example.test",
	})
	templateOption, err := provisioner.CustomTemplateOptions(p.GetOptions(),
		templateData, x509util.DefaultKEMLeafTemplate)
	if err != nil {
		t.Fatal(err)
	}
	signOptions = append(signOptions, templateOption)
	interrupted := errors.New("fixture stopped before signer")
	reserved := false
	chain, err := a.SignKEMWithContext(signContext, public, &x509.Certificate{
		DNSNames: []string{"repair.example.test"}, KeyUsage: x509.KeyUsageKeyEncipherment,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}, provisioner.SignOptions{}, func(ctx context.Context) error {
		if _, err := adapter.ReservePoPOrder(ctx, account.ID, account.ProvisionerID, order.ID, token); err != nil {
			return err
		}
		reserved = true
		return interrupted
	}, func(context.Context, []*x509.Certificate) error {
		t.Error("unexpected signed result after interrupted reservation")
		return interrupted
	}, signOptions...)
	if !reserved || !errors.Is(err, interrupted) || len(chain) != 0 {
		t.Fatalf("real issuance did not stop after reservation: reserved=%v, error=%v", reserved, err)
	}
	return order.ID
}
