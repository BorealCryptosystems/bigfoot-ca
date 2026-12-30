// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	apilog "github.com/BorealCryptosystems/bigfoot-ca/certificates/api/log"
	"net/http"
	"path"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	certdb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

type preparedACMEFixture struct {
	public           boundOrder
	issuer           issuerListenerFixture
	instance         *CA
	db               *acmedb.DB
	order            *acme.Order
	prov             *provisioner.ACME
	csr              *x509.CertificateRequest
	binding          authority.ACMEOrderBinding
	checkResult      func(acme.ClassicLocalSignedResult)
	interruptResult  error
	afterBegin       func()
	cancelAfterBegin bool
}

func (f issuerListenerFixture) acmeRights(t *testing.T, allowed decision.Permission, subjects ...decision.Algorithm) {
	t.Helper()
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	plan, err := f.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	rules := listenerRules(plan.Spec.Issuers)
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	if len(subjects) == 0 {
		subjects = []decision.Algorithm{{Name: "ECDSA", Curve: "P-256"}}
	}
	for _, v := range plan.Spec.Issuers {
		for _, subject := range subjects {
			usage := x509.KeyUsageDigitalSignature
			if subject.Name == "RSA" {
				usage |= x509.KeyUsageKeyEncipherment
			}
			rules.Certificates = append(rules.Certificates, decision.Policy{
				Scope: decision.Scope{
					Protocol: decision.ACME, Provisioner: boundProvisioner, Population: "all",
					Generation: v.Path.Generation, Signer: v.Profile,
					Subject: decision.Profile{Algorithm: subject, Usage: usage, Extended: mask},
				},
				Global: decision.Rights{Issue: allowed}, CertificateSigning: decision.Permitted,
			})
			rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Token: true,
				Policy: decision.Policy{Scope: rules.Certificates[len(rules.Certificates)-1].Scope, Global: decision.Rights{Revoke: decision.Allow}},
			})
		}
	}
	f.changeListener(t, plan.Spec, rules, []issuers.Source{f.source}, registry.Digest{})
}

func newPreparedACMEFixture(t *testing.T, initial, current decision.Permission, subjects ...decision.Algorithm) preparedACMEFixture {
	t.Helper()
	return newPreparedACMEPolicyFixture(t, initial, current, nil, subjects...)
}

func newPreparedACMEPolicyFixture(t *testing.T, initial, current decision.Permission, configure func(*provisioner.ACME), subjects ...decision.Algorithm) preparedACMEFixture {
	t.Helper()
	return newPreparedACMEBackendFixture(t, initial, current, configure, "bbolt", subjects...)
}

func newPreparedACMEBackendFixture(t *testing.T, initial, current decision.Permission, configure func(*provisioner.ACME), engine string, subjects ...decision.Algorithm) preparedACMEFixture {
	return newPreparedACMEOwnerFixture(t, initial, current, configure, engine, nil, subjects...)
}

func newPreparedACMEOwnerFixture(t *testing.T, initial, current decision.Permission, configure func(*provisioner.ACME), engine string, instrument func(*certdb.DB), subjects ...decision.Algorithm) preparedACMEFixture {
	t.Helper()
	return newPreparedACMEIssuerFixture(t, initial, current, configure, engine, instrument, "ECDSA", subjects...)
}

func newPreparedACMEIssuerFixture(t *testing.T, initial, current decision.Permission, configure func(*provisioner.ACME), engine string, instrument func(*certdb.DB), issuerProfile string, subjects ...decision.Algorithm) preparedACMEFixture {
	t.Helper()
	cfg := budgetAuthorityConfig(t)
	cfg.DB.Type = engine
	cfg.InsecureAddress = budgetListener(t).Addr().String()
	listener := budgetListener(t)
	id := enableBoundOrders(t, cfg, listener)
	if len(subjects) != 0 {
		prov := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.ACME)
		prov.SignaturePolicy = &provisioner.SignaturePolicy{}
		seen := make(map[string]bool)
		for _, subject := range subjects {
			if !seen[subject.Name] {
				prov.SignaturePolicy.AllowedProfiles = append(prov.SignaturePolicy.AllowedProfiles, subject.Name)
				seen[subject.Name] = true
			}
		}
	}
	if configure != nil {
		configure(cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.ACME))
	}
	f := activateIssuerListenerProfile(t, cfg, id, issuerProfile)
	f.acmeRights(t, initial, subjects...)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	if instrument != nil {
		instrument(instance.auth.GetDatabase().(*certdb.DB))
	}
	handler := instance.acmeSrv.Handler
	instance.acmeSrv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := apilog.WithErrorLogger(r.Context(), func(_ http.ResponseWriter, _ *http.Request, err error) {
			if coded, ok := err.(interface{ StatusCode() int }); ok && coded.StatusCode() >= 500 {
				t.Logf("ACME fixture internal error: %v", err)
			}
		})
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
	serveBudgetListener(t, instance, instance.acmeSrv, listener)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	public := newBoundOrder(t, instance)
	db := instance.acmeDB.(*acmedb.DB)
	ctx := t.Context()
	o, err := db.GetOrder(ctx, path.Base(public.location))
	require.NoError(t, err)
	// The issuance boundary consumes a genuinely persisted authorization.
	// Challenge validation is exercised by its own integration campaign.
	az, err := db.GetAuthorization(ctx, o.AuthorizationIDs[0])
	require.NoError(t, err)
	az.Status = acme.StatusValid
	require.NoError(t, db.UpdateValidatedAuthorization(ctx, az))
	require.NoError(t, o.UpdateStatus(ctx, db))
	require.Equal(t, acme.StatusReady, o.Status)
	require.NotNil(t, o.Assignment)
	if current != initial {
		f.acmeRights(t, current, subjects...)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"order.example.test"},
	}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	prov, err := instance.auth.LoadProvisionerByID(id)
	require.NoError(t, err)
	return preparedACMEFixture{
		public: public,
		issuer: f, instance: instance, db: db, order: o, prov: prov.(*provisioner.ACME), csr: csr,
		binding: authority.ACMEOrderBinding{
			Assignment: *o.Assignment, OrderID: o.ID, AccountID: o.AccountID, ProvisionerID: id,
			InitialPolicyDigest: sha256.Sum256(o.InitialPolicyJSON),
		},
	}
}

func (f *preparedACMEFixture) sign(t *testing.T, expectSuccess bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p, err := f.instance.auth.PrepareACMEIssuer(ctx, f.binding, f.order.InitialPolicyJSON)
	require.NoError(t, err)
	serial, err := acmedb.NewClassicLocalSerial()
	require.NoError(t, err)
	intent := acme.ClassicLocalFinalizationIntent{
		Assignment: f.order.Assignment,
		OrderID:    f.order.ID, AccountID: f.order.AccountID, ProvisionerID: f.order.ProvisionerID,
		CSR: acme.RoutedSignatureCSR{DER: f.csr.Raw}, Serial: serial, IssuerFingerprint: p.IssuerFingerprint(),
		CertificateDataJSON: p.CertificateData(),
	}
	reserved, digest, err := f.db.ReserveClassicLocalFinalization(ctx, intent)
	require.NoError(t, err)
	f.order = reserved
	signOps, err := f.prov.AuthorizeSign(ctx, "")
	require.NoError(t, err)
	data := x509util.CreateTemplateData("", []string{"order.example.test"})
	template, err := provisioner.CustomTemplateOptions(f.prov.GetOptions(), data, x509util.DefaultLeafTemplate)
	require.NoError(t, err)
	signOps = append(signOps, template)
	now := time.Now().UTC()
	opts := provisioner.SignOptions{
		NotBefore: provisioner.NewTimeDuration(f.order.NotBefore),
		NotAfter:  provisioner.NewTimeDuration(now.Add(time.Hour)),
	}
	begun := 0
	cb := authority.PreauthorizedSignCallbacks{
		Serial: serial, CSRHash: sha256.Sum256(f.csr.Raw), IssuerFingerprint: p.IssuerFingerprint(),
		BeforeSign: func(ctx context.Context) error {
			begun++
			err := f.db.BeginClassicLocalSigning(ctx, intent, digest)
			if err == nil && f.afterBegin != nil {
				f.afterBegin()
			}
			if err == nil && f.cancelAfterBegin {
				cancel()
			}
			return err
		},
		AfterSign: func(ctx context.Context, der [][]byte, metadata []byte) error {
			recovered := acme.ClassicLocalRecoveredResult{
				Assignment: intent.Assignment,
				OrderID:    intent.OrderID, AccountID: intent.AccountID, ProvisionerID: intent.ProvisionerID,
				CSR: intent.CSR, CSRHash: sha256.Sum256(f.csr.Raw), IssuerFingerprint: intent.IssuerFingerprint,
				Serial: serial, IntentDigest: digest, ChainDER: der, CertificateDataJSON: metadata,
			}
			result := acme.ClassicLocalValidationView(recovered)
			if err := acme.ValidateClassicSQLRecoveredResult(result); err != nil {
				return err
			}
			if err := acme.ValidateClassicSQLIssuedOrder(f.order, result); err != nil {
				return err
			}
			observation, err := f.instance.auth.ObserveACMEResult(ctx, f.binding, f.csr.Raw, serial, intent.IssuerFingerprint)
			if err != nil {
				return err
			}
			input := acme.ClassicLocalSignedResult{
				RegistryResult: observation,
				OrderID:        intent.OrderID, AccountID: intent.AccountID, ProvisionerID: intent.ProvisionerID,
				CSRHash: result.CSRHash, IssuerFingerprint: intent.IssuerFingerprint,
				Serial: serial, IntentDigest: digest, ChainDER: der, CertificateDataJSON: metadata,
			}
			if f.checkResult != nil {
				f.checkResult(input)
			}
			if f.interruptResult != nil {
				return f.interruptResult
			}
			if err := f.db.RecordClassicLocalSignedResult(ctx, input); err != nil {
				return err
			}
			if err := f.instance.auth.StoreClassicSQLCertificate(ctx, certdb.ClassicSQLCACertificate{
				OrderID: intent.OrderID, AccountID: intent.AccountID, ProvisionerID: intent.ProvisionerID,
				CSRHash: result.CSRHash, IssuerFingerprint: intent.IssuerFingerprint,
				Serial: serial, IntentDigest: digest, ChainDER: der, CertificateDataJSON: metadata,
			}); err != nil {
				return err
			}
			published, err := f.db.PublishClassicLocalSignedResult(ctx, f.order.ID)
			if err == nil {
				f.order = published
			}
			return err
		},
	}
	check := func(s *registry.Store, leaf *x509.Certificate, grant registry.Authorization) (registry.Authorization, error) {
		if err := acme.ValidateIssuedOrderIdentifiers(f.order, leaf, f.csr); err != nil {
			return registry.Authorization{}, err
		}
		return f.order.ClassifyFinalization(ctx, f.db, f.prov, s, grant, f.csr.Raw)
	}
	chain, err := p.Sign(ctx, f.csr.Raw, opts, cb, check, signOps...)
	if f.cancelAfterBegin {
		require.ErrorIs(t, err, context.Canceled)
		require.Empty(t, chain)
		require.Equal(t, 1, begun)
		return
	}
	if f.interruptResult != nil {
		require.ErrorIs(t, err, f.interruptResult)
		require.Empty(t, chain)
		require.Equal(t, 1, begun)
		require.Equal(t, acme.StatusProcessing, f.order.Status)
		return
	}
	if !expectSuccess {
		require.Error(t, err)
		require.Empty(t, chain)
		require.Zero(t, begun)
		_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
		require.ErrorIs(t, err, registry.ErrMissing)
		return
	}
	require.NoError(t, err)
	require.Equal(t, 1, begun)
	require.Equal(t, acme.StatusValid, f.order.Status)
	require.NoError(t, chain[0].CheckSignatureFrom(chain[1]))
	require.NoError(t, chain[0].VerifyHostname("order.example.test"))
	stored, err := f.db.GetClassicLocalSignedResult(ctx, f.order.ID)
	require.NoError(t, err)
	require.Equal(t, f.order.Assignment, stored.Assignment)
	require.Equal(t, chain[0].Raw, stored.ChainDER[0])
	_, err = p.Sign(ctx, f.csr.Raw, opts, cb, check, signOps...)
	require.Error(t, err)
	require.Equal(t, 1, begun)
}

func TestPreparedACMEIssuer(t *testing.T) {
	for _, row := range []struct {
		name             string
		initial, current decision.Permission
		success          bool
	}{
		{"allowed", decision.Allow, decision.Allow, true},
		{"current-denial", decision.Allow, decision.Deny, false},
		{"initial-denial", decision.Deny, decision.Allow, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newPreparedACMEFixture(t, row.initial, row.current)
			f.sign(t, row.success)
		})
	}
}

func TestPreparedACMEIssuerRejectsBinding(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	for _, raw := range [][]byte{nil, make([]byte, provisioner.MaxACMEOrderPolicyBytes+1)} {
		binding := f.binding
		binding.InitialPolicyDigest = sha256.Sum256(raw)
		_, err := f.instance.auth.PrepareACMEIssuer(t.Context(), binding, raw)
		require.Error(t, err)
	}
	for _, mutate := range []func(*authority.ACMEOrderBinding){
		func(b *authority.ACMEOrderBinding) { b.ProvisionerID = "acme/foreign" },
		func(b *authority.ACMEOrderBinding) { b.AccountID = "" },
		func(b *authority.ACMEOrderBinding) { b.OrderID = "bad\norder" },
		func(b *authority.ACMEOrderBinding) { b.Assignment.Policy = sha256.Sum256([]byte("different")) },
		func(b *authority.ACMEOrderBinding) { b.Assignment.Epoch++ },
		func(b *authority.ACMEOrderBinding) { b.InitialPolicyDigest = [32]byte{} },
	} {
		bad := f.binding
		mutate(&bad)
		_, err := f.instance.auth.PrepareACMEIssuer(t.Context(), bad, f.order.InitialPolicyJSON)
		require.Error(t, err)
	}
}

// A new fixed target changes only new orders. The earlier policy and path
// continue to govern a previously accepted order that remains authorized.
func TestPreparedACMEKeepsOriginalIssuer(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	head, err := f.issuer.store.CurrentRevision()
	require.NoError(t, err)
	plan, err := f.issuer.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	document, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
	require.NoError(t, err)
	var original authority.IssuerPolicies
	require.NoError(t, json.Unmarshal(document, &original))
	next, source, _ := registerNextIssuer(t, f.issuer.store, f.issuer.url+"-next")
	spec := plan.Spec
	spec.Issuers = append(spec.Issuers, next)
	for i := range spec.Bindings {
		if spec.Bindings[i].Protocol == registry.ACME && spec.Bindings[i].Provisioner == boundProvisioner {
			spec.Bindings[i].Fixed = next.Path.Generation
		}
	}
	rules := listenerRules(spec.Issuers)
	rules.Certificates = original.Certificates
	rules.Revocation = original.Revocation
	f.issuer.changeListener(t, spec, rules, []issuers.Source{f.issuer.source, source}, next.CRLScope)
	require.NotEqual(t, next.Path.Generation, f.binding.Assignment.Path.Generation)
	f.sign(t, true)
}

func TestPreparedACMERejectsDifferentOrderFacts(t *testing.T) {
	for _, name := range []string{"account", "order", "identifiers"} {
		t.Run(name, func(t *testing.T) {
			f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
			switch name {
			case "account":
				f.binding.AccountID += "-foreign"
			case "order":
				f.binding.OrderID += "-foreign"
			case "identifiers":
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
					DNSNames: []string{"unrequested.example.test"},
				}, key)
				require.NoError(t, err)
				f.csr, err = x509.ParseCertificateRequest(der)
				require.NoError(t, err)
			}
			f.sign(t, false)
		})
	}
}

func TestACMELocalIntentRequiresAssignment(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	prepared, err := f.instance.auth.PrepareACMEIssuer(t.Context(), f.binding, f.order.InitialPolicyJSON)
	require.NoError(t, err)
	serial, err := acmedb.NewClassicLocalSerial()
	require.NoError(t, err)
	intent := acme.ClassicLocalFinalizationIntent{
		OrderID: f.order.ID, AccountID: f.order.AccountID, ProvisionerID: f.order.ProvisionerID,
		CSR: acme.RoutedSignatureCSR{DER: f.csr.Raw}, Serial: serial, IssuerFingerprint: prepared.IssuerFingerprint(),
		CertificateDataJSON: prepared.CertificateData(),
	}
	_, _, err = f.db.ReserveClassicLocalFinalization(t.Context(), intent)
	require.Error(t, err)
	assignment := *f.order.Assignment
	assignment.Policy = sha256.Sum256([]byte("substitution"))
	intent.Assignment = &assignment
	_, _, err = f.db.ReserveClassicLocalFinalization(t.Context(), intent)
	require.Error(t, err)
	unchanged, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, f.order, unchanged)
	intent.Assignment = f.order.Assignment
	_, digest, err := f.db.ReserveClassicLocalFinalization(t.Context(), intent)
	require.NoError(t, err)
	intent.Assignment = &assignment
	require.Error(t, f.db.BeginClassicLocalSigning(t.Context(), intent, digest))
}

func TestBoundACMEHTTPFinalize(t *testing.T) {
	f := newPreparedACMEFixture(t, decision.Allow, decision.Allow)
	ctx := t.Context()
	ready, err := f.public.client.GetOrderContext(ctx, f.public.location)
	require.NoError(t, err)
	require.Equal(t, acme.StatusReady, ready.Status)
	require.NoError(t, f.public.client.FinalizeOrderContext(ctx, ready.FinalizeURL, f.csr))
	completed, err := f.public.client.GetOrderContext(ctx, f.public.location)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, completed.Status)
	leaf, chain, err := f.public.client.GetCertificateContext(ctx, completed.CertificateURL)
	require.NoError(t, err)
	require.NotEmpty(t, chain)
	require.NoError(t, leaf.CheckSignatureFrom(chain[0]))
	require.NoError(t, leaf.VerifyHostname("order.example.test"))
	require.Equal(t, f.csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo)
	stored, err := f.db.GetClassicLocalSignedResult(ctx, f.order.ID)
	require.NoError(t, err)
	require.Equal(t, f.order.Assignment, stored.Assignment)
	require.Equal(t, leaf.Raw, stored.ChainDER[0])
	require.NoError(t, f.public.client.FinalizeOrderContext(ctx, completed.FinalizeURL, f.csr))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: f.csr.DNSNames,
	}, key)
	require.NoError(t, err)
	other, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	err = f.public.client.FinalizeOrderContext(ctx, completed.FinalizeURL, other)
	var problem *acme.Error
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:badCSR", problem.Type)
	ids, _, err := f.issuer.store.Entries(registry.ByAccount(sha256.Sum256([]byte(f.order.AccountID))), 0, 10)
	require.NoError(t, err)
	require.Len(t, ids, 1)
}
