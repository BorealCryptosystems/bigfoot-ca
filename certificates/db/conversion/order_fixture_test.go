// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/google/uuid"
	"github.com/smallstep/nosql"
)

type orderFixture struct {
	src     Source
	db      *acmedb.DB
	store   *authoritydb.DB
	ca      *x509.Certificate
	key     *ecdsa.PrivateKey
	account *acme.Account
	path    registry.Path
}

func orderEngines(t *testing.T, test func(*testing.T, *orderFixture)) {
	t.Helper()
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			f := newOrderFixture(t, engine)
			test(t, f)
		})
	}
}

func orderKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sourceMust(t, err)
	return k
}

func newOrderFixture(t *testing.T, engine registry.Engine) *orderFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	key := orderKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Offline order issuer"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	sourceMust(t, err)
	ca, err := x509.ParseCertificate(der)
	sourceMust(t, err)
	src := sealedSource(t, engine, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil, nil, nil)
	driver, err := nosql.New(string(engine), src.Path, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	sourceMust(t, err)
	store := &authoritydb.DB{DB: driver}
	db, err := acmedb.NewForExistingAuthority(store)
	sourceMust(t, err)
	f := &orderFixture{src: src, db: db, store: store, ca: ca, key: key,
		path: registry.Path{Generation: uuid.New(), Version: sha256.Sum256(der), Chain: orderID("approved historical path")},
	}
	t.Cleanup(func() {
		if f.store != nil {
			sourceMust(t, f.store.Close())
		}
	})
	f.account = f.newAccount(t, "acme/frozen")
	return f
}

func (f *orderFixture) newAccount(t *testing.T, provisioner string) *acme.Account {
	t.Helper()
	acc := &acme.Account{Key: &jose.JSONWebKey{Key: &orderKey(t).PublicKey}, Status: acme.StatusValid, ProvisionerID: provisioner}
	sourceMust(t, f.db.CreateAccount(t.Context(), acc))
	return acc
}

func (f *orderFixture) freeze(t *testing.T) Source {
	t.Helper()
	sourceMust(t, f.store.Close())
	f.store = nil
	var err error
	f.src.Seal, err = SourceSeal(f.src.Path, f.src.Engine, f.src.Limits)
	sourceMust(t, err)
	return f.src
}

func (f *orderFixture) ready(t *testing.T) *acme.Order {
	t.Helper()
	end := time.Now().UTC().Add(time.Hour)
	name := acme.Identifier{Type: acme.DNS, Value: "leaf.example.test"}
	az := &acme.Authorization{AccountID: f.account.ID, Status: acme.StatusValid, Identifier: name, ExpiresAt: end}
	sourceMust(t, f.db.CreateAuthorization(t.Context(), az))
	o := &acme.Order{AccountID: f.account.ID, ProvisionerID: f.account.ProvisionerID,
		Identifiers: []acme.Identifier{name}, AuthorizationIDs: []string{az.ID}, Status: acme.StatusReady, ExpiresAt: end}
	sourceMust(t, f.db.CreateOrder(t.Context(), o))
	return o
}

func (f *orderFixture) replacement(t *testing.T, acc *acme.Account, ref, host string) *acme.Order {
	t.Helper()
	end := time.Now().UTC().Add(time.Hour)
	name := acme.Identifier{Type: acme.DNS, Value: host}
	az := &acme.Authorization{AccountID: acc.ID, Status: acme.StatusPending, Identifier: name, ExpiresAt: end,
		Challenges: []*acme.Challenge{{Type: acme.HTTP01, AccountID: acc.ID, Status: acme.StatusPending, Value: host}}}
	o := &acme.Order{AccountID: acc.ID, ProvisionerID: acc.ProvisionerID, Replaces: ref,
		Identifiers: []acme.Identifier{name}, Status: acme.StatusPending, ExpiresAt: end}
	sourceMust(t, f.db.CreateOrderReplacing(t.Context(), o, []*acme.Authorization{az}, ref))
	return o
}

type orderCut int

const (
	afterOrderReservation orderCut = iota
	afterOrderStart
	afterOrderSignature
	afterOrderResult
	afterOrderReceipt
	afterOrderPublication
)

func (f *orderFixture) issue(t *testing.T, cut orderCut) (*acme.Order, *x509.Certificate) {
	t.Helper()
	ctx := t.Context()
	o := f.ready(t)
	key := orderKey(t)
	name := o.Identifiers[0].Value
	req := &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}}
	csr, err := x509.CreateCertificateRequest(rand.Reader, req, key)
	sourceMust(t, err)
	serial, err := acmedb.NewClassicLocalSerial()
	sourceMust(t, err)
	n, ok := new(big.Int).SetString(serial, 10)
	if !ok {
		t.Fatal("invalid generated serial")
	}
	intent := acme.ClassicLocalFinalizationIntent{
		OrderID: o.ID, AccountID: o.AccountID, ProvisionerID: o.ProvisionerID, CSR: acme.ClassicX509CSR{DER: csr},
		IssuerFingerprint: sha256.Sum256(f.ca.Raw), Serial: serial,
	}
	_, digest, err := f.db.ReserveClassicLocalFinalization(ctx, intent)
	sourceMust(t, err)
	if cut == afterOrderReservation {
		return o, nil
	}
	sourceMust(t, f.db.BeginClassicLocalSigning(ctx, intent, digest))
	if cut == afterOrderStart {
		return o, nil
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{SerialNumber: n, Subject: req.Subject, DNSNames: req.DNSNames, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, f.ca, &key.PublicKey, f.key)
	sourceMust(t, err)
	leaf, err := x509.ParseCertificate(der)
	sourceMust(t, err)
	sourceMust(t, leaf.CheckSignatureFrom(f.ca))
	if cut == afterOrderSignature {
		return o, leaf
	}
	data, err := json.Marshal(authoritydb.CertificateData{Provisioner: &authoritydb.ProvisionerData{ID: o.ProvisionerID, Name: "frozen", Type: "ACME"}})
	sourceMust(t, err)
	result := acme.ClassicLocalSignedResult{OrderID: o.ID, AccountID: o.AccountID, ProvisionerID: o.ProvisionerID,
		CSRHash: sha256.Sum256(csr), IssuerFingerprint: intent.IssuerFingerprint, Serial: serial, IntentDigest: digest,
		ChainDER: [][]byte{der, f.ca.Raw}, CertificateDataJSON: data}
	sourceMust(t, f.db.RecordClassicLocalSignedResult(ctx, result))
	if cut == afterOrderResult {
		return o, leaf
	}
	sourceMust(t, f.store.StoreClassicSQLCertificate(authoritydb.ClassicSQLCACertificate{
		OrderID:             result.OrderID,
		AccountID:           result.AccountID,
		ProvisionerID:       result.ProvisionerID,
		CSRHash:             result.CSRHash,
		IssuerFingerprint:   result.IssuerFingerprint,
		Serial:              result.Serial,
		IntentDigest:        result.IntentDigest,
		ChainDER:            result.ChainDER,
		CertificateDataJSON: result.CertificateDataJSON,
	}))
	if cut == afterOrderReceipt {
		return o, leaf
	}
	published, err := f.db.PublishClassicLocalSignedResult(ctx, o.ID)
	sourceMust(t, err)
	return published, leaf
}
