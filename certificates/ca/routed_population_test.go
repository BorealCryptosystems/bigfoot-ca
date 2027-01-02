// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

func applyGroupChange(t *testing.T, store *registry.Store, guard *registry.Guard, draft registry.PopulationDraft) {
	t.Helper()
	ctx := t.Context()
	draft.Author = "operator"
	draft.Reason = "test approved certificate policy"
	plan, err := store.PreparePopulation(ctx, draft)
	require.NoError(t, err)
	ref := plan.Fingerprint()
	require.NoError(t, store.ApprovePopulation(ctx, ref, "approver"))
	next, err := guard.ActivatePopulation(ctx, store, ref, "operator")
	require.NoError(t, err)
	require.Equal(t, draft.Base.Number+1, next.Number)
}

func migrationGroup(name string, initial, successor transitionIssuer, renewal decision.Algorithm, rekey decision.Algorithm) registry.CertificateGroup {
	id := uuid.New()
	return registry.CertificateGroup{
		ID: id, Name: name, State: registry.GroupActive,
		Access: []registry.GroupAccess{{Protocol: registry.Native, Provisioner: transitionID, Binding: "all"}},
		Policy: &decision.PopulationPolicy{
			Group: id.String(), Version: 1,
			Windows: []decision.Window{
				{
					ID: "initial", Operation: decision.Issue, Allow: true,
					Generation: initial.spec.Path.Generation.String(),
					Profiles:   []decision.Algorithm{initial.spec.Profile}, MaxSeconds: 3600,
				},
				{
					ID: "extended", Operation: decision.Renew, Allow: true,
					Generation: successor.spec.Path.Generation.String(),
					Profiles:   []decision.Algorithm{renewal}, MaxSeconds: 2400,
				},
				{
					ID: "fresh", Operation: decision.Rekey, Allow: true,
					Generation: successor.spec.Path.Generation.String(),
					Profiles:   []decision.Algorithm{rekey}, MaxSeconds: 1800,
				},
			},
		},
	}
}

func (l observedLeaf) membership(t *testing.T, s *registry.Store, assigned, current, origin uuid.UUID) {
	t.Helper()
	member, err := s.Membership(sha256.Sum256(l.cert.Raw))
	require.NoError(t, err)
	require.Equal(t, l.id, member.Issuance)
	require.Equal(t, assigned, member.Assigned)
	require.Equal(t, current, member.Current)
	require.Equal(t, origin, member.Origin)
}

func (h transitionClient) deniedRenewal(t *testing.T, reason string) errs.Error {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.base+"renew", nil)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	res, err := h.http.Do(req)
	require.NoError(t, err)
	defer func() { require.NoError(t, res.Body.Close()) }()
	require.Equal(t, http.StatusForbidden, res.StatusCode)
	var problem errs.Error
	require.NoError(t, json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&problem))
	require.Equal(t, reason, problem.Code)
	return problem
}

// Exercise the same identity under the same provisioner, including the same
// SPKI on two different leaves. Membership must follow the issued DER.
func TestRoutedPopulationLifecycle(t *testing.T) {
	exerciseRoutedPopulations(t, "")
}

func TestRoutedPopulationCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseRoutedPopulations(t, binary)
}

func exerciseRoutedPopulations(t *testing.T, binary string) {
	t.Helper()
	cfg := budgetAuthorityConfig(t)
	cfg.AuthorityConfig.Template = &config.ASN1DN{}
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer, private := transitionSignerWithKey(t, cfg)
	password := ""
	if binary != "" {
		ps := cfg.AuthorityConfig.Provisioners
		password = prepareSelectionProvisioner(t, ps[len(ps)-1].(*provisioner.JWK), private)
	}
	first := makeTransitionIssuer(t, "one", cfg.InsecureAddress, false)
	third := makeTransitionIssuer(t, "three", cfg.InsecureAddress, true)
	for _, issuer := range []transitionIssuer{first, third} {
		root := filepath.Join(t.TempDir(), "holder.pem")
		require.NoError(t, os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.parent.Raw}), 0600))
		cfg.Root = append(cfg.Root, root)
	}
	f := transitionSite(t, first)
	guard := f.openTransition(t, cfg, nil)
	first.register(t, f.store)
	rights := decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow}
	f.transitionRights(t, []transitionIssuer{first}, first.spec.CRLScope, rights, third.spec.Profile)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	client := newTransitionClient(t, cfg, roots, signer)
	const name = "same.example"
	key := transitionKey(t, false)
	old := client.issueWithKey(t, name, key, uuid.Nil, 201)
	third.register(t, f.store)
	f.transitionRights(t, []transitionIssuer{first, third}, third.spec.CRLScope, rights, first.spec.Profile, third.spec.Profile)

	classic := migrationGroup("classic", first, first, first.spec.Profile, third.spec.Profile)
	moving := migrationGroup("moving", first, third, first.spec.Profile, third.spec.Profile)
	remedy := migrationGroup("fix", first, third, third.spec.Profile, third.spec.Profile)
	closed := migrationGroup("closed", first, third, third.spec.Profile, third.spec.Profile)
	closed.State = registry.GroupDisabled
	auto := migrationGroup("return", first, third, first.spec.Profile, third.spec.Profile)
	auto.Policy.ReturnToOriginOnCompliantRekey = true
	pool := migrationGroup("other-origin", first, third, first.spec.Profile, third.spec.Profile)
	pool.Policy.Windows[2].MaxSeconds = 1200
	head, catalog, err := f.store.CertificateGroups()
	require.NoError(t, err)
	catalog.Groups = append(catalog.Groups, classic, moving, remedy, closed, auto, pool)
	applyGroupChange(t, f.store, guard, registry.PopulationDraft{Base: head, Catalog: catalog, Action: "configure"})
	if binary != "" {
		exercisePopulationCLI(t, binary, cfg, instance, f, first, third, moving, password)
		return
	}
	def := registry.DefaultGroupID(f.store.AuthorityID())
	old.receipt(t, f.store, first)
	old.membership(t, f.store, def, def, def)
	client.issueInGroup(t, name, key, uuid.Nil, "missing", 403)
	client.issueInGroup(t, name, key, uuid.Nil, closed.Name, 403)
	client.issueInGroup(t, name, key, third.spec.Path.Generation, moving.Name, 403)
	client.issueInGroup(t, name, transitionKey(t, true), uuid.Nil, classic.Name, 403)
	sdk, err := NewClient("https://"+cfg.Address, WithTransport(client.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
	}, key)
	require.NoError(t, err)
	request := &api.SignRequest{
		CsrPEM: api.NewCertificateRequest(&x509.CertificateRequest{Raw: der}),
		OTT:    sdkGroupToken(t, signer, name, der, nil, &pool.Name), Population: &moving.Name,
	}
	denied, err := sdk.SignWithContext(t.Context(), request)
	require.Error(t, err)
	require.Nil(t, denied)
	request.Population = &pool.Name
	issued, err := sdk.SignWithContext(t.Context(), request)
	require.NoError(t, err)
	other := observedLeaf{id: uuid.MustParse(issued.IssuanceID), name: name, cert: issued.ServerPEM.Certificate, issuer: issued.CaPEM.Certificate}
	other.membership(t, f.store, pool.ID, pool.ID, pool.ID)
	request.Population = &classic.Name
	denied, err = sdk.SignWithContext(t.Context(), request)
	require.Error(t, err)
	require.Nil(t, denied)
	request.Population = &closed.Name
	request.OTT = sdkGroupToken(t, signer, name, der, nil, &closed.Name)
	denied, err = sdk.SignWithContext(t.Context(), request)
	require.Nil(t, denied)
	var forbidden *errs.Error
	require.ErrorAs(t, err, &forbidden)
	require.Equal(t, "GROUP_UNKNOWN", forbidden.Code)

	a := client.issueInGroup(t, name, key, uuid.Nil, classic.Name, 201)
	b := client.issueInGroup(t, name, key, first.spec.Path.Generation, moving.Name, 201)
	require.Equal(t, a.cert.RawSubjectPublicKeyInfo, b.cert.RawSubjectPublicKeyInfo)
	require.NotEqual(t, a.cert.Raw, b.cert.Raw)
	for _, l := range []observedLeaf{a, b} {
		l.receipt(t, f.store, first)
		l.check(t, client, first, third, false)
		require.LessOrEqual(t, l.cert.NotAfter.Sub(l.cert.NotBefore), time.Hour)
	}
	a.membership(t, f.store, classic.ID, classic.ID, classic.ID)
	b.membership(t, f.store, moving.ID, moving.ID, moving.ID)

	holder := client.holder(t, b, key)
	holder.successor(t, "renew?population=classic", nil, nil, 400)
	holder.successor(t, "renew", []byte(`{"population":"classic"}`), nil, 400)
	holder.successor(t, "rekey", successorBody(t, key), nil, 403)
	renewed := holder.successor(t, "renew", nil, nil, 201)
	require.Equal(t, b.cert.RawSubjectPublicKeyInfo, renewed.cert.RawSubjectPublicKeyInfo)
	require.LessOrEqual(t, renewed.cert.NotAfter.Sub(renewed.cert.NotBefore), 40*time.Minute)
	renewed.check(t, client, third, first, false, first.spec.Profile)
	renewed.receipt(t, f.store, third)
	renewed.membership(t, f.store, moving.ID, moving.ID, moving.ID)

	sameIssuer := client.holder(t, a, key).successor(t, "rekey", successorBody(t, transitionKey(t, true)), nil, 201)
	sameIssuer.check(t, client, first, third, false, third.spec.Profile)
	sameIssuer.membership(t, f.store, classic.ID, classic.ID, classic.ID)

	head, catalog, err = f.store.CertificateGroups()
	require.NoError(t, err)
	applyGroupChange(t, f.store, guard, registry.PopulationDraft{
		Base: head, Catalog: catalog, Action: "move", Target: remedy.ID,
		Fingerprints: []registry.Digest{sha256.Sum256(b.cert.Raw)},
	})
	b.receipt(t, f.store, first)
	b.membership(t, f.store, moving.ID, remedy.ID, moving.ID)
	a.membership(t, f.store, classic.ID, classic.ID, classic.ID)
	problem := holder.deniedRenewal(t, "REKEY_REQUIRED")
	require.Contains(t, problem.Error(), first.spec.Profile.Name)
	require.Contains(t, problem.Error(), third.spec.Profile.Name)
	holder.successor(t, "rekey", successorBody(t, transitionKey(t, false)), nil, 403)
	changed := holder.successor(t, "rekey", successorBody(t, transitionKey(t, true)), nil, 201)
	changed.check(t, client, third, first, false)
	changed.membership(t, f.store, remedy.ID, remedy.ID, moving.ID)
	require.LessOrEqual(t, changed.cert.NotAfter.Sub(changed.cert.NotBefore), 30*time.Minute)
	b.check(t, client, first, third, false)
	another := client.issueInGroup(t, name, transitionKey(t, false), uuid.Nil, classic.Name, 201)
	another.check(t, client, first, third, false)
	head, catalog, err = f.store.CertificateGroups()
	require.NoError(t, err)
	applyGroupChange(t, f.store, guard, registry.PopulationDraft{
		Base: head, Catalog: catalog, Action: "move", Target: auto.ID,
		Fingerprints: []registry.Digest{sha256.Sum256(b.cert.Raw), sha256.Sum256(other.cert.Raw), sha256.Sum256(a.cert.Raw)},
	})
	b.membership(t, f.store, moving.ID, auto.ID, moving.ID)
	other.membership(t, f.store, pool.ID, auto.ID, pool.ID)
	// A return is conditional on compatibility with both policies. Here
	// classic would require a different issuer for the proposed rekey.
	client.holder(t, a, key).successor(t, "rekey", successorBody(t, transitionKey(t, true)), nil, 403)
	unchanged := client.holder(t, a, key).successor(t, "renew", nil, nil, 201)
	unchanged.membership(t, f.store, auto.ID, auto.ID, classic.ID)
	for _, tc := range []struct {
		leaf  observedLeaf
		group registry.CertificateGroup
	}{{b, moving}, {other, pool}} {
		fresh := client.holder(t, tc.leaf, key).successor(t, "rekey", successorBody(t, transitionKey(t, true)), nil, 201)
		fresh.membership(t, f.store, tc.group.ID, tc.group.ID, tc.group.ID)
		fresh.check(t, client, third, first, false)
		require.LessOrEqual(t, fresh.cert.NotAfter.Sub(fresh.cert.NotBefore), time.Duration(tc.group.Policy.Windows[2].MaxSeconds)*time.Second)
		tc.leaf.membership(t, f.store, tc.group.ID, auto.ID, tc.group.ID)
		tc.leaf.check(t, client, first, third, false)
	}
	client.revoke(t, b)
	require.NoError(t, instance.auth.ScopedLists().Publish(t.Context(), first.spec.CRLScope))
	b.check(t, client, first, third, true)
	changed.check(t, client, third, first, false)
	holder.successor(t, "renew", nil, nil, 403)
}

func exercisePopulationCLI(t *testing.T, binary string, cfg *config.Config, instance *CA, f issuerListenerFixture, first, third transitionIssuer, group registry.CertificateGroup, provisionerPassword string) {
	t.Helper()
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	pwd := []byte(rand.Text())
	defer clear(pwd)
	prov, err := os.ReadFile(provisionerPassword)
	require.NoError(t, err)
	defer clear(prov)
	require.NoError(t, os.WriteFile(path("password"), pwd, 0600))
	// The two remaining CA roots authenticate holders, not the service.
	service := instance.auth.GetRootCertificates()[0]
	tlsRoot := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.Raw})
	require.NoError(t, os.WriteFile(path("service.pem"), tlsRoot, 0600))
	for name, issuer := range map[string]transitionIssuer{"old.pem": first, "new.pem": third} {
		require.NoError(t, os.WriteFile(path(name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.parent.Raw}), 0600))
	}
	run := func(op string, args ...string) {
		t.Helper()
		base := []string{"ca", op, "--ca-url=https://" + cfg.Address, "--root=" + path("service.pem"), "--ca-root=" + path("old.pem"), "--password-file=" + path("password")}
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, append(base, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "BIGFOOTPATH="+path("bigfoot"), "STEPPATH="+path("step"))
		output, err := cmd.CombinedOutput()
		require.False(t, bytes.Contains(output, pwd) || bytes.Contains(output, prov), "credential leaked")
		require.NoError(t, err, "command %s: %s", op, output)
	}
	read := func(name string, issuer transitionIssuer) *x509.Certificate {
		t.Helper()
		data, err := os.ReadFile(path(name))
		require.NoError(t, err)
		p, tail := pem.Decode(data)
		require.NotNil(t, p)
		i, _ := pem.Decode(tail)
		require.NotNil(t, i)
		require.Equal(t, issuer.cert.Raw, i.Bytes)
		leaf, err := x509.ParseCertificate(p.Bytes)
		require.NoError(t, err)
		require.NoError(t, leaf.CheckSignatureFrom(issuer.cert))
		member, err := f.store.Membership(sha256.Sum256(p.Bytes))
		require.NoError(t, err)
		require.Equal(t, group.ID, member.Current)
		return leaf
	}
	run("certificate", "--population="+group.Name, "--provisioner=witness", "--provisioner-password-file="+provisionerPassword,
		"--kty=EC", "same.example", path("old.crt"), path("old.key"))
	old := read("old.crt", first)
	next := "--successor-ca-root=" + path("new.pem")
	run("renew", next, "--out="+path("renewed.crt"), path("old.crt"), path("old.key"))
	renewed := read("renewed.crt", third)
	require.Equal(t, old.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo)
	run("rekey", next, "--kty=ML-DSA-65", "--out-cert="+path("new.crt"), "--out-key="+path("new.key"), path("old.crt"), path("old.key"))
	fresh := read("new.crt", third)
	_, alg, err := decision.ParseSigningKey(fresh.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	require.Equal(t, third.spec.Profile, alg)
	require.NotEqual(t, old.RawSubjectPublicKeyInfo, fresh.RawSubjectPublicKeyInfo)
	require.Equal(t, old.Raw, read("old.crt", first).Raw)
}
