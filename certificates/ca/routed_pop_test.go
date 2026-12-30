// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/compositekem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/stretchr/testify/require"
)

type boundPoPFixture struct {
	rawOrder     []byte
	key          *mlkem.PrivateKey
	afterReserve func()
	afterClaim   func()
	afterResult  func()
	instance     *CA
	issuer       issuerListenerFixture
	db           *acmedb.DB
	client       *ACMEClient
	order        *acme.Order
	location     string
	spki         []byte
}

// The KEM proof traverses the real HTTPS/JWS challenge endpoint. DNS ownership
// is a persisted valid authorization; this test does not qualify DNS validation.
func newBoundPoPFixture(t *testing.T, profile mlkem.Profile) *boundPoPFixture {
	t.Helper()
	return newPoPFixture(t, profile, true)
}
func newPoPFixture(t *testing.T, profile mlkem.Profile, bound bool) *boundPoPFixture {
	t.Helper()
	return newPoPBackendFixture(t, profile, bound, "bbolt")
}

func newPoPBackendFixture(t *testing.T, profile mlkem.Profile, bound bool, engine string) *boundPoPFixture {
	t.Helper()
	cfg := budgetAuthorityConfig(t)
	cfg.DB.Type = engine
	cfg.AuthorityConfig.AuthorityID = "29aaf940-93fa-4c93-a334-0ec8a24eb64f"
	cfg.InsecureAddress = budgetListener(t).Addr().String()
	listener := budgetListener(t)
	id := enableBoundOrders(t, cfg, listener)
	p := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.ACME)
	p.KEMEnrollment = &provisioner.KEMEnrollment{AllowedMethods: []string{"acme-pop-01"}, DefaultMethod: "acme-pop-01", RequireCryptographicProof: true}
	p.KEMPolicy = &provisioner.KEMPolicy{AllowedProfiles: []string{string(profile)}}
	cfg.ACMEPoP = &config.ACMEPoPConfig{MaxActiveOrders: 8, MaxActivePerAccount: 4,
		MaxStoredOrderBytes: 256 << 10, SweepBatchSize: 1, SweepIntervalSeconds: 30}
	f := activateIssuerListener(t, cfg, id)
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	plan, err := f.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	rules := listenerRules(plan.Spec.Issuers)
	mask, ok := decision.ExtendedUsages(nil)
	require.True(t, ok)
	for _, spec := range plan.Spec.Issuers {
		rules.Certificates = append(rules.Certificates, decision.Policy{
			Scope: decision.Scope{Protocol: decision.ACME, Provisioner: id, Population: "all", Generation: spec.Path.Generation,
				Signer: spec.Profile, Subject: decision.Profile{Algorithm: decision.Algorithm{Name: string(profile)}, Usage: x509.KeyUsageKeyEncipherment, Extended: mask}},
			Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted,
		})
		rules.Revocation = append(rules.Revocation, authority.RevocationGrant{Token: true, Policy: decision.Policy{Scope: rules.Certificates[len(rules.Certificates)-1].Scope, Global: decision.Rights{Revoke: decision.Allow}}})
	}
	f.changeListener(t, plan.Spec, rules, []issuers.Source{f.source}, registry.Digest{})
	options := []Option{WithQuiet(true), WithLocalStoreInitialization(true)}
	if bound {
		options = append(options, WithIssuerService(f.service))
	}
	instance, err := New(cfg, options...)
	require.NoError(t, err)
	serveBudgetListener(t, instance, instance.acmeSrv, listener)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	client, err := NewACMEClientWithAccountAlgorithmContext(t.Context(), instance.acmePublicURL+"/"+id+"/directory", nil, jose.ES256, WithRootFile(cfg.Root[0]))
	require.NoError(t, err)
	t.Cleanup(client.client.CloseIdleConnections)
	key, err := mlkem.Generate(profile)
	require.NoError(t, err)
	t.Cleanup(key.Destroy)
	public, err := key.PublicKey()
	require.NoError(t, err)
	spki, err := mlkem.MarshalSPKI(public)
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{"identifiers": []acme.Identifier{{Type: acme.DNS, Value: "order.example.test"}, {Type: acme.PoP, Value: ""}}, "popKey": base64.RawURLEncoding.EncodeToString(spki)})
	require.NoError(t, err)
	created, err := client.NewTrackedOrderContext(t.Context(), raw)
	require.NoError(t, err)
	db := instance.acmeDB.(*acmedb.DB)
	stored, err := db.GetOrder(t.Context(), path.Base(created.ID))
	require.NoError(t, err)
	if bound {
		require.NotNil(t, stored.Assignment)
	} else {
		require.Nil(t, stored.Assignment)
	}
	require.NotNil(t, stored.PoP)
	for _, url := range created.AuthorizationURLs {
		az, err := client.GetAuthzContext(t.Context(), url)
		require.NoError(t, err)
		if az.Identifier.Type == acme.PoP {
			require.Len(t, az.Challenges, 1)
			require.NoError(t, client.ValidateKEMChallengeContext(t.Context(), az.Challenges[0], key, raw))
		} else {
			real, err := db.GetAuthorization(t.Context(), path.Base(url))
			require.NoError(t, err)
			challenge := real.Challenges[0]
			challenge.Status = acme.StatusValid
			challenge.AuthorizationID = real.ID
			require.NoError(t, db.UpdateChallenge(t.Context(), challenge))
		}
	}
	require.NoError(t, stored.UpdateStatus(t.Context(), db))
	require.Equal(t, acme.StatusReady, stored.Status)
	return &boundPoPFixture{instance: instance, issuer: f, db: db, client: client, order: stored, location: created.ID, spki: spki, rawOrder: raw, key: key}
}

func TestRoutedPoPHTTP(t *testing.T) {
	profiles := []mlkem.Profile{mlkem.MLKEM512, mlkem.MLKEM768, mlkem.MLKEM1024}
	for _, p := range compositekem.Profiles() {
		profiles = append(profiles, mlkem.Profile(p))
	}
	for _, profile := range profiles {
		if !profile.Available() {
			require.NotEqual(t, "1", os.Getenv("BIGFOOT_REQUIRE_OPENSSL"))
			require.True(t, compositekem.Profile(profile) == compositekem.MLKEM768BrainpoolP256 || compositekem.Profile(profile) == compositekem.MLKEM1024BrainpoolP384)
			t.Run(string(profile)+"/unavailable", func(t *testing.T) { k, err := mlkem.Generate(profile); require.Error(t, err); require.Nil(t, k) })
			continue
		}
		t.Run(string(profile), func(t *testing.T) { testRoutedPoPHTTP(t, profile) })
	}
}
func testRoutedPoPHTTP(t *testing.T, profile mlkem.Profile) {
	f := newBoundPoPFixture(t, profile)
	public, err := f.client.GetOrderContext(t.Context(), f.location)
	require.NoError(t, err)
	require.NoError(t, f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL))
	stored, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, stored.Status)
	certificate, err := f.db.GetCertificate(t.Context(), stored.CertificateID)
	require.NoError(t, err)
	require.Equal(t, f.spki, certificate.Leaf.RawSubjectPublicKeyInfo)
	require.Equal(t, x509.KeyUsageKeyEncipherment, certificate.Leaf.KeyUsage)
	require.NoError(t, composite.CheckKEMIssuer(certificate.Leaf, certificate.Intermediates[0]))
	recorded, err := f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.NoError(t, err)
	require.Equal(t, recorded.Request.Serial, certificate.Leaf.SerialNumber.String())
	require.Equal(t, sha256.Sum256(certificate.Leaf.RawTBSCertificate), recorded.Request.TBSHash)
	require.NoError(t, f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL))
	second, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, stored.CertificateID, second.CertificateID)
	state, err := f.issuer.store.Receipt(recorded.ID)
	require.NoError(t, err)
	require.Equal(t, certificate.Leaf.Raw, state.Leaf)
	require.True(t, certificate.Leaf.NotAfter.After(time.Now()))
}

func TestSingleIssuerPoPHTTP(t *testing.T) {
	f := newPoPFixture(t, mlkem.MLKEM768, false)
	public, err := f.client.GetOrderContext(t.Context(), f.location)
	require.NoError(t, err)
	require.NoError(t, f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL))
	order, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, order.Status)
	certificate, err := f.db.GetCertificate(t.Context(), order.CertificateID)
	require.NoError(t, err)
	chain := append([]*x509.Certificate{certificate.Leaf}, certificate.Intermediates...)
	require.Equal(t, f.spki, chain[0].RawSubjectPublicKeyInfo)
	require.NoError(t, composite.VerifyKEMChain(chain, f.instance.auth.GetRootCertificates(), time.Now()))
	require.NoError(t, f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL))
}

func TestRoutedPoPCurrentPolicyRefusal(t *testing.T) {
	f := newBoundPoPFixture(t, mlkem.MLKEM768)
	public, err := f.client.GetOrderContext(t.Context(), f.location)
	require.NoError(t, err)
	head, err := f.issuer.store.CurrentRevision()
	require.NoError(t, err)
	proposal, err := f.issuer.store.LoadProposal(head.Candidate)
	require.NoError(t, err)
	raw, err := f.issuer.store.LoadPolicyDocument(head.Candidate)
	require.NoError(t, err)
	var policies authority.IssuerPolicies
	require.NoError(t, json.Unmarshal(raw, &policies))
	for i := range policies.Certificates {
		policies.Certificates[i].Global.Issue = decision.Deny
	}
	f.issuer.changeListener(t, proposal.Spec, policies, []issuers.Source{f.issuer.source}, registry.Digest{})
	err = f.client.FinalizePoPOrderContext(t.Context(), public.FinalizeURL)
	var problem *acme.Error
	require.ErrorAs(t, err, &problem)
	require.Equal(t, "urn:ietf:params:acme:error:unauthorized", problem.Type)
	order, err := f.db.GetOrder(t.Context(), f.order.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusReady, order.Status)
	_, err = f.issuer.store.ByIntent(registry.ACME, sha256.Sum256([]byte(f.order.ID)), sha256.Sum256([]byte(f.order.AccountID)))
	require.ErrorIs(t, err, registry.ErrMissing)
}
