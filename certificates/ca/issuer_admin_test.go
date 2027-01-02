// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/google/uuid"
	"github.com/smallstep/linkedca"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type issuerAPIClient struct {
	http        *http.Client
	credentials *AdminClient
	base        string
	sdk         bool
	binary      string
	root        string
	requests    *atomic.Int64
	loss        *issuerResponseLoss
}

func (c issuerAPIClient) call(t *testing.T, method, path string, body any, want int) []byte {
	t.Helper()
	if c.requests != nil {
		before := c.requests.Load()
		defer func() { require.Equal(t, before+1, c.requests.Load(), "expected one target request") }()
	}
	// Malformed wire inputs and absent credentials remain direct HTTP tests;
	// all well-formed, authenticated calls use the selected public interface.
	_, rawBody := body.(string)
	if c.credentials != nil && !rawBody && !strings.Contains(path, "generation=x&generation=y") && (c.sdk || c.binary != "") {
		return c.callInterface(t, method, path, body, want)
	}
	var buf []byte
	var err error
	if body != nil {
		if value, ok := body.(string); ok {
			buf = []byte(value)
		} else {
			buf, err = json.Marshal(body)
			require.NoError(t, err)
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), method, c.base+"/admin"+path, bytes.NewReader(buf))
	require.NoError(t, err)
	if c.credentials != nil {
		token, err := c.credentials.generateAdminToken(req.URL)
		require.NoError(t, err)
		req.Header.Set("Authorization", token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	require.NoError(t, err)
	data, err := readLimitedClientBody(res.Body, maxClientResponseBytes)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	require.Equal(t, want, res.StatusCode, method+" "+path)
	for _, hidden := range []string{"KeyRef", "PRIVATE KEY", "password", "Authorization", "OwnerRef", "encryptedKey"} {
		require.NotContains(t, string(data), hidden)
	}
	return data
}

func TestIssuerAdminHTTP(t *testing.T) {
	exerciseIssuerAdministration(t, false, "")
}

func TestIssuerAdminSDK(t *testing.T) {
	exerciseIssuerAdministration(t, true, "")
}

func TestIssuerAdminCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseIssuerAdministration(t, false, binary)
}

func TestIssuerAdminSDKResponseLoss(t *testing.T) {
	exerciseIssuerAdministration(t, true, "", issuerAdminTestOptions{loseResponse: true})
}

func TestIssuerAdminCLIResponseLoss(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseIssuerAdministration(t, false, binary, issuerAdminTestOptions{loseResponse: true})
}

func exerciseIssuerAdministration(t *testing.T, sdk bool, binary string, options ...issuerAdminTestOptions) {
	t.Helper()
	var option issuerAdminTestOptions
	if len(options) != 0 {
		option = options[0]
	}
	cfg := budgetAuthorityConfig(t)
	cfg.AuthorityConfig.AuthorityID = uuid.NewString()
	if strings.Contains(option.profile, "SLH") {
		cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{Enabled: true}
	}
	listener, public := budgetListener(t), budgetListener(t)
	cfg.Address = listener.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	cfg.AuthorityConfig.EnableAdmin = true
	cfg.AuthorityConfig.Provisioners = nil
	signer := transitionSigner(t, cfg)
	acmePolicy := &provisioner.SignaturePolicy{AllowedProfiles: []string{"RSA"}}
	if option.acmePreview != nil {
		acmePolicy = option.acmePreview.policy
	}
	initial := append(cfg.AuthorityConfig.Provisioners, &provisioner.ACME{
		Name: "orders", Type: "ACME", ReplacementIdentifierPolicy: "exact",
		SignaturePolicy: acmePolicy,
	})
	cfg.AuthorityConfig.Provisioners = nil
	require.NoError(t, InitializeLocalAdministration(cfg, initial, "operator"))
	bootstrap, err := New(cfg, WithQuiet(true))
	require.NoError(t, err)
	login, err := bootstrap.auth.LoadProvisionerByName("witness")
	require.NoError(t, err)
	first, ok := bootstrap.auth.LoadAdminBySubProv("operator", login.GetName())
	require.True(t, ok)
	second := &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN, ProvisionerId: login.GetID(), Subject: "observer"}
	require.NoError(t, bootstrap.auth.StoreAdmin(t.Context(), second, login))
	third := &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN, ProvisionerId: login.GetID(), Subject: "registrar"}
	require.NoError(t, bootstrap.auth.StoreAdmin(t.Context(), third, login))
	fourth := &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN, ProvisionerId: login.GetID(), Subject: "auditor"}
	require.NoError(t, bootstrap.auth.StoreAdmin(t.Context(), fourth, login))
	orders, err := bootstrap.auth.LoadProvisionerByName("orders")
	require.NoError(t, err)
	require.NoError(t, bootstrap.Stop())
	e := makeTransitionIssuer(t, "admin", cfg.InsecureAddress, false)
	f := transitionSite(t, e)
	f.openTransition(t, cfg, nil)
	e.register(t, f.store)
	spec := registry.RevisionSpec{
		Issuers:  []registry.IssuerSpec{e.spec},
		Bindings: []registry.IssuerBinding{{Protocol: registry.Native, Provisioner: login.GetID(), Fixed: e.spec.Path.Generation}},
	}
	policy := listenerRules(spec.Issuers)
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	policy.Certificates = []decision.Policy{{
		Scope: decision.Scope{
			Generation: e.spec.Path.Generation, Signer: e.spec.Profile, Protocol: decision.Native, Provisioner: login.GetID(), Population: "all",
			Subject: decision.Profile{Algorithm: e.spec.Profile, Usage: x509.KeyUsageDigitalSignature, Extended: mask},
		},
		Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted,
	}}
	policy.Revocation = []authority.RevocationGrant{{
		Token: true,
		Policy: decision.Policy{
			Scope:  policy.Certificates[0].Scope,
			Global: decision.Rights{Revoke: decision.Allow, Issue: decision.Deny},
		},
	}}
	f.changeListener(t, spec, policy, []issuers.Source{e.source}, e.spec.CRLScope)
	s := f.store
	r := f.service.Runtime()
	grant := authority.IssuerAdminGrant{
		Authority: s.AuthorityID(), AdminAuthority: first.AuthorityId, AdminID: first.Id,
		LoginProvisioner: login.GetID(), TargetProvisioner: login.GetID(),
		Validate: true, Activate: true,
	}
	reader := grant
	reader.AdminID = second.Id
	reader.Read = true
	reader.ReadImpact = true
	reader.ReadStatus = true
	reader.Activate = false
	reader.Validate = false
	registrar := authority.IssuerAdminGrant{
		Authority: s.AuthorityID(), AdminAuthority: first.AuthorityId, AdminID: third.Id,
		LoginProvisioner: login.GetID(), TargetProvisioner: orders.GetID(), UpdateACMEReplacement: true, ReadStatus: true, ReadImpact: true,
	}
	auditor := reader
	auditor.AdminID = fourth.Id
	grant.RotateJWK = true
	grant.AllowException = option.largePolicy
	if option.population != nil || option.merge != nil {
		grant.ReadPopulations = true
		grant.ProposePopulations = true
		grant.ApprovePopulations = true
		grant.ActivatePopulations = true
		grant.SimulatePopulations = true
		grant.MovePopulations = true
		grant.ExemptPopulations = true
		grant.EmergencyPopulations = true
	}
	management, err := r.EnableAdministration([]authority.IssuerAdminGrant{grant, reader, registrar, auditor})
	require.NoError(t, err)
	instance, err := New(cfg, WithQuiet(true), WithIssuerService(f.service))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	var requests atomic.Int64
	var loss *issuerResponseLoss
	if option.loseResponse {
		loss = &issuerResponseLoss{}
	}
	handler := instance.srv.Handler
	instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/admin/issuer-populations" || strings.HasPrefix(req.URL.Path, "/admin/issuer-revisions/") || strings.HasPrefix(req.URL.Path, "/admin/key-") || strings.HasPrefix(req.URL.Path, "/admin/issuances/") {
			requests.Add(1)
		}
		if loss != nil && req.Method == http.MethodPost && req.URL.Path == "/admin/issuer-revisions/activate" && loss.armed.CompareAndSwap(true, false) {
			capture := &issuerDiscardResponse{ResponseWriter: w}
			handler.ServeHTTP(capture, req)
			loss.status.Store(int64(capture.status))
			panic(http.ErrAbortHandler)
		}
		handler.ServeHTTP(w, req)
	})
	roots := serveBudgetListener(t, instance, instance.srv, listener)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	native := newTransitionClient(t, cfg, roots, signer)
	leaf := native.issue(t, "issued.example", false, uuid.Nil, http.StatusCreated)
	newIssuerClient := func(subject string) *AdminClient {
		return issuerProfileClient(t, cfg, subject, login.GetID(), option.profile)
	}
	actor := issuerAPIClient{http: native.http, base: "https://" + cfg.Address, credentials: newIssuerClient("operator")}
	other := issuerAPIClient{http: newTransitionClient(t, cfg, roots, signer).http, base: actor.base, credentials: newIssuerClient("observer")}
	actor.sdk, other.sdk = sdk, sdk
	actor.binary, other.binary = binary, binary
	actor.root, other.root = cfg.Root[0], cfg.Root[0]
	actor.requests, other.requests = &requests, &requests
	actor.loss, other.loss = loss, loss
	if option.merge != nil {
		option.merge(actor, native, leaf)
		return
	}
	if option.population != nil {
		option.population(actor, other)
		return
	}
	anonymous := actor
	anonymous.credentials = nil
	const current = "/issuer-revisions/current"
	const validate = "/issuer-revisions/validate"
	const activate = "/issuer-revisions/activate"
	anonymous.call(t, "GET", current, nil, 401)
	actor.call(t, "GET", current, nil, 403)
	if option.largePolicy {
		addLargePolicy(t, &spec, &policy)
		candidate, _ := f.prepareListener(t, spec, policy, []issuers.Source{e.source})
		require.NoError(t, management.Stage(candidate))
		checkLargePolicy(t, actor, other, s, candidate.Activation, policy)
		return
	}
	if option.largeRevision {
		spec.MaxPopulationPrincipals = 50000
		group := spec.Bindings[0]
		group.Population = "operations"
		group.Principals = make([]registry.Digest, 40000)
		for i := range group.Principals {
			group.Principals[i] = sha256.Sum256([]byte(uuid.NewString()))
		}
		spec.Bindings = append(spec.Bindings, group)
		row := policy.Certificates[0]
		row.Scope.Population = group.Population
		policy.Certificates = append(policy.Certificates, row)
		right := policy.Revocation[0]
		right.Policy.Scope = row.Scope
		policy.Revocation = append(policy.Revocation, right)
		candidate, _ := f.prepareListener(t, spec, policy, []issuers.Source{e.source})
		require.NoError(t, management.Stage(candidate))
		checkLargeAdmin(t, actor, other, candidate.Activation, group.Principals)
		return
	}
	var before authority.RevisionView
	require.NoError(t, json.Unmarshal(other.call(t, "GET", current+"?generation="+e.spec.Path.Generation.String(), nil, 200), &before))
	require.Len(t, before.Revocation, 1)
	require.True(t, before.Revocation[0].Token)
	require.False(t, before.Revocation[0].Self)
	checkIssuerAdminSLHScopes(t, other)
	require.Len(t, before.ACME, 1)
	require.Equal(t, "exact", before.ACME[0].ReplacementIdentifierPolicy)
	require.Len(t, before.Issuers, 1)
	require.Equal(t, [][]byte{e.parent.Raw, e.cert.Raw}, before.Issuers[0].DER)
	other.call(t, "GET", current+"?generation="+uuid.NewString(), nil, 404)
	if option.profile == "" {
		// Malformed wire requests are exercised by the classical HTTP recipe.
		// Proof transports reject malformed targets before the business route.
		other.call(t, "GET", current+"?generation=x&generation=y", nil, 400)
	}
	acmeAdmin := newIssuerClient("registrar")
	old, err := other.credentials.GetProvisioner(WithProvisionerName("witness"))
	require.NoError(t, err)
	require.NotEmpty(t, old.Details.GetJWK().PolicyRevision)
	next := proto.Clone(old).(*linkedca.Provisioner)
	alias, err := json.Marshal(&jose.JSONWebKey{Key: e.cert.PublicKey, KeyID: "witness", Algorithm: string(jose.ES256), Use: "sig"})
	require.NoError(t, err)
	next.Details.GetJWK().PublicKey = alias
	require.Error(t, actor.credentials.UpdateProvisioner("witness", next))
	local := &config.Config{AuthorityConfig: &config.AuthConfig{}}
	replacement := transitionSigner(t, local)
	key, err := json.Marshal(local.AuthorityConfig.Provisioners[0].(*provisioner.JWK).Key)
	require.NoError(t, err)
	next.Details.GetJWK().PublicKey = key
	require.Error(t, other.credentials.UpdateProvisioner("witness", next))
	bad := proto.Clone(next).(*linkedca.Provisioner)
	bad.Details.GetJWK().SignaturePolicy = nil
	var diagnostic *AdminClientError
	require.ErrorAs(t, actor.credentials.UpdateProvisioner("witness", bad), &diagnostic)
	require.Equal(t, "conflict", diagnostic.Type)
	require.NotNil(t, diagnostic.Conflict)
	require.Equal(t, "issuer_revision_required", diagnostic.Conflict.Reason)
	require.NoError(t, actor.credentials.UpdateProvisioner("witness", next))
	got, err := other.credentials.GetProvisioner(WithProvisionerName("witness"))
	require.NoError(t, err)
	require.Equal(t, key, got.Details.GetJWK().PublicKey)
	require.NotEqual(t, old.Details.GetJWK().PolicyRevision, got.Details.GetJWK().PolicyRevision)
	require.Error(t, actor.credentials.UpdateProvisioner("witness", old))
	native.issue(t, "old.example", false, uuid.Nil, http.StatusUnauthorized)
	native.signer = replacement
	ac, err := other.credentials.GetProvisioner(WithProvisionerName("orders"))
	require.NoError(t, err)
	require.Equal(t, "exact", ac.Details.GetACME().ReplacementIdentifierPolicy)
	ac.Details.GetACME().ReplacementIdentifierPolicy = "overlap"
	require.Error(t, actor.credentials.UpdateProvisioner("orders", ac))
	stale := proto.Clone(ac).(*linkedca.Provisioner)
	require.NoError(t, acmeAdmin.UpdateProvisioner("orders", ac))
	read, err := other.credentials.GetProvisioner(WithProvisionerName("orders"))
	require.NoError(t, err)
	require.Equal(t, "overlap", read.Details.GetACME().ReplacementIdentifierPolicy)
	require.Equal(t, ac.Details.GetACME().KemRevision, read.Details.GetACME().KemRevision)
	require.NotEqual(t, stale.Details.GetACME().KemRevision, read.Details.GetACME().KemRevision)
	stale.Details.GetACME().ReplacementIdentifierPolicy = "exact"
	require.Error(t, acmeAdmin.UpdateProvisioner("orders", stale))
	var unchangedView authority.RevisionView
	require.NoError(t, json.Unmarshal(other.call(t, "GET", current+"?generation="+e.spec.Path.Generation.String(), nil, 200), &unchangedView))
	require.Len(t, unchangedView.ACME, 1)
	require.Equal(t, "overlap", unchangedView.ACME[0].ReplacementIdentifierPolicy)
	require.Equal(t, read.Details.GetACME().KemRevision, unchangedView.ACME[0].Revision)
	before.ACME = unchangedView.ACME
	require.Equal(t, before, unchangedView)
	issued, err := s.Issuance(leaf.id)
	require.NoError(t, err)
	require.Equal(t, leaf.cert.SerialNumber.String(), issued.Request.Serial)
	nextLeaf := native.issue(t, "new.example", false, uuid.Nil, http.StatusCreated)
	require.Equal(t, e.cert.Raw, nextLeaf.issuer.Raw)
	auditorClient := other
	auditorClient.credentials = newIssuerClient("auditor")
	continuation := exerciseIssuerPages(t, native, actor, other, auditorClient)
	// Complete the normal CRL publication before changing the issuer revision.
	// The revoked key remains blocked; publication does not clear that decision.
	require.NoError(t, instance.auth.ScopedLists().Publish(t.Context(), e.spec.CRLScope))
	exerciseACMEProfilePreview(t, f, management, actor, other, spec, policy, e, orders.GetID(), option.acmePreview)
	if option.acmePreview != nil {
		return
	}
	// Preview must expose the loss even when issuance has been disabled and
	// the omitted revocation row leaves nothing to inspect syntactically.
	missingRights := policy
	missingRights.Certificates = nil
	missingRights.Revocation = nil
	missingCandidate, _ := f.prepareListener(t, spec, missingRights, []issuers.Source{e.source})
	require.NoError(t, management.Stage(missingCandidate))
	missingInput := map[string]any{"authority": s.AuthorityID(), "epoch": s.Epoch(),
		"expectedRevision": missingCandidate.Activation.Expected.Number,
		"candidate":        hex.EncodeToString(missingCandidate.Activation.Candidate[:])}
	var lossView authority.RevisionView
	require.NoError(t, json.Unmarshal(actor.call(t, "POST", validate, missingInput, 200), &lossView))
	require.NotNil(t, lossView.Admissible)
	require.False(t, *lossView.Admissible)
	require.NotEmpty(t, lossView.RevocationLosses)
	require.Empty(t, lossView.Revocation)
	actor.call(t, "POST", activate, missingInput, 409)
	require.NoError(t, management.Withdraw())
	policy.Revocation[0].Self = true
	policy.Certificates[0].GraceSeconds = 60
	policy.Certificates[0].MaxGraceSeconds = 60
	policy.Certificates[0].Provisioner.Issue = decision.Deny
	head, err := s.CurrentRevision()
	require.NoError(t, err)
	digest, err := policy.Digest(time.Now())
	require.NoError(t, err)
	q := registry.Proposal{
		Expected: head.Number, Previous: head.Candidate, Authority: s.AuthorityID(), Epoch: s.Epoch(), Spec: spec,
		Policy: digest, Approval: sha256.Sum256([]byte(uuid.NewString())), Participants: []uuid.UUID{f.config.Site.Domain},
	}
	ref, err := s.PrepareRevision(q, time.Now())
	require.NoError(t, err)
	c := authority.IssuerCandidate{
		Keys: listenerCatalog(t, s, spec.Issuers, []issuers.Source{e.source}), Policies: policy,
		Activation: registry.Activation{
			Candidate: ref, Expected: head, Epoch: q.Epoch, Authority: q.Authority, Policy: digest, Approval: q.Approval, OtherRoles: []identity.PublicKey{},
		},
	}
	require.NoError(t, management.Stage(c))
	in := map[string]any{"authority": q.Authority, "epoch": q.Epoch, "expectedRevision": q.Expected, "candidate": hex.EncodeToString(ref[:])}
	if option.profile == "" {
		actor.call(t, "POST", validate, `{"epoch":1,"epoch":1}`, 400)
		actor.call(t, "POST", validate, `{"key":"local"}`, 400)
		actor.call(t, "POST", validate, string(bytes.Repeat([]byte("a"), 4097)), 413)
	}
	var preview authority.RevisionView
	require.NoError(t, json.Unmarshal(actor.call(t, "POST", validate, in, 200), &preview))
	require.Equal(t, unchangedView.ACME, preview.ACME)
	require.Len(t, preview.Revocation, 1)
	require.True(t, preview.Revocation[0].Self)
	require.True(t, preview.Revocation[0].Token)
	require.Len(t, preview.Renewal, 1)
	require.Equal(t, int64(0), *preview.Renewal[0].Previous)
	require.Equal(t, int64(60), *preview.Renewal[0].Proposed)
	unchanged, err := s.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, head, unchanged)
	other.call(t, "POST", activate, in, 403)
	actor.call(t, "POST", activate, in, 200)
	actor.call(t, "POST", activate, in, 409)
	var after authority.RevisionView
	require.NoError(t, json.Unmarshal(other.call(t, "GET", current, nil, 200), &after))
	require.Equal(t, before.Revision+1, after.Revision)
	require.Equal(t, preview.Revocation, after.Revocation)
	require.Equal(t, int64(60), *after.Renewal[0].Previous)
	require.Equal(t, int64(60), *after.Renewal[0].Proposed)
	other.call(t, "GET", continuation, nil, 404)
	require.Equal(t, decision.Deny, after.Policies[0].Provisioner.Issue)
	native.issue(t, "denied.example", false, uuid.Nil, http.StatusForbidden)
	var state authority.IssuanceView
	path := "/issuances/" + leaf.id.String() + "/status"
	require.NoError(t, json.Unmarshal(other.call(t, "GET", path, nil, 200), &state))
	actor.call(t, "GET", path, nil, 403)
	foreign := other
	foreign.credentials = acmeAdmin
	foreign.call(t, "GET", path, nil, 404)
	other.call(t, "GET", "/issuances/"+uuid.NewString()+"/status", nil, 404)
	require.False(t, state.Blocked)
	impact := "/key-impacts/" + leaf.id.String()
	other.call(t, "GET", impact, nil, 404)
	// The removed declaration route cannot mutate state, even for an administrator.
	if !sdk && binary == "" {
		actor.call(t, "POST", "/key-compromises", map[string]any{"issuanceId": leaf.id}, 404)
	}
	native.post(t, "revoke", leaf.id.String(), map[string]any{}, map[string]any{
		"issuanceId": leaf.id.String(), "serial": leaf.cert.SerialNumber.String(), "passive": true, "reasonCode": 1,
	}, http.StatusOK)
	actor.call(t, "GET", impact, nil, 403)
	foreign.call(t, "GET", impact, nil, 404)
	var page authority.ImpactPage
	require.NoError(t, json.Unmarshal(other.call(t, "GET", impact, nil, 200), &page))
	require.Len(t, page.Items, 1)
	require.Equal(t, leaf.id, page.Items[0].Issuance)
	other.call(t, "GET", impact+"?cursor=invalid", nil, 404)
	require.NoError(t, json.Unmarshal(other.call(t, "GET", path, nil, 200), &state))
	require.True(t, state.Blocked)
	require.True(t, state.Revoked)
	require.False(t, state.Covered)
}

func exerciseIssuerPages(t *testing.T, native transitionClient, actor, reader, other issuerAPIClient) string {
	t.Helper()
	key := transitionKey(t, false)
	var first uuid.UUID
	var firstLeaf observedLeaf
	want := map[uuid.UUID]bool{}
	for i := 0; i < 33; i++ {
		leaf := native.issueWithKey(t, "pages.example", key, uuid.Nil, http.StatusCreated)
		if i == 0 {
			first = leaf.id
			firstLeaf = leaf
		}
		want[leaf.id] = true
	}
	var state authority.IssuanceView
	require.NoError(t, json.Unmarshal(reader.call(t, "GET", "/issuances/"+first.String()+"/status", nil, 200), &state))
	native.post(t, "revoke", first.String(), map[string]any{}, map[string]any{
		"issuanceId": first.String(), "serial": firstLeaf.cert.SerialNumber.String(), "passive": true, "reasonCode": 1,
	}, http.StatusOK)
	base := "/key-impacts/" + first.String()
	read := func(c issuerAPIClient, path string) authority.ImpactPage {
		t.Helper()
		var p authority.ImpactPage
		require.NoError(t, json.Unmarshal(c.call(t, "GET", path, nil, 200), &p))
		return p
	}
	one := read(reader, base)
	require.Len(t, one.Items, 32)
	require.NotEmpty(t, one.Cursor)
	token := base + "?cursor=" + one.Cursor
	other.call(t, "GET", token, nil, 404)
	alternate := read(other, base)
	require.NotEqual(t, one.Cursor, alternate.Cursor)
	two := read(reader, token)
	require.Empty(t, two.Cursor)
	for _, item := range append(one.Items, two.Items...) {
		require.True(t, want[item.Issuance])
		delete(want, item.Issuance)
	}
	require.Empty(t, want)
	reader.call(t, "GET", token, nil, 404)
	pending := read(reader, base)
	require.NotEmpty(t, pending.Cursor)
	return base + "?cursor=" + pending.Cursor
}
