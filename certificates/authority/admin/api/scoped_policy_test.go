// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql"
	"google.golang.org/protobuf/proto"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminDB "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

func localProvisionerContext(t *testing.T) (context.Context, *adminDB.DB, *linkedca.Provisioner) {
	t.Helper()
	raw, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := raw.Close(); err != nil {
			t.Error(err)
		}
	})
	store, err := adminDB.New(raw, "authority")
	if err != nil {
		t.Fatal(err)
	}
	ctx := admin.NewContext(context.Background(), store)
	ctx = linkedca.NewContextWithAdmin(ctx, &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN})
	p := &linkedca.Provisioner{
		Type: linkedca.Provisioner_ACME,
		Name: "test",
		Details: &linkedca.ProvisionerDetails{
			Data: &linkedca.ProvisionerDetails_ACME{
				ACME: &linkedca.ACMEProvisioner{RequireEab: true},
			},
		},
	}
	if err := store.CreateProvisioner(ctx, p); err != nil {
		t.Fatal(err)
	}
	p, err = store.GetProvisioner(ctx, p.Id)
	if err != nil {
		t.Fatal(err)
	}
	return linkedca.NewContextWithProvisioner(ctx, p), store, p
}

func TestScopedPolicyStorage(t *testing.T) {
	ctx, store, p := localProvisionerContext(t)
	snapshot := adminDB.WithPolicySnapshot(ctx, p)
	next := proto.Clone(p).(*linkedca.Provisioner)
	next.Policy = &linkedca.Policy{X509: &linkedca.X509Policy{
		AllowWildcardNames: true,
		Deny:               &linkedca.X509Names{Dns: []string{"bad.example.org"}, CommonNames: []string{"forbidden"}},
	}}
	if err := store.ValidateScopedPolicyUpdate(ctx, next); err == nil {
		t.Fatal("ordinary provisioner edit accepted a policy")
	}
	ordinary := linkedca.NewContextWithAdmin(snapshot, &linkedca.Admin{Type: linkedca.Admin_ADMIN})
	if err := store.ValidateScopedPolicyUpdate(ordinary, next); err == nil {
		t.Fatal("ordinary administrator authorized")
	}
	if err := store.ValidateScopedPolicyUpdate(snapshot, next); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateProvisioner(snapshot, next); err != nil {
		t.Fatal(err)
	}
	if err := store.ValidateScopedPolicyUpdate(snapshot, p); err == nil {
		t.Fatal("stale snapshot accepted")
	}
	if err := store.ValidateScopedPolicyUpdate(ctx, p); err == nil {
		t.Fatal("ordinary update removed policy")
	}
	reloaded, err := store.GetProvisioner(ctx, p.Id)
	if err != nil || !proto.Equal(reloaded.Policy, next.Policy) {
		t.Fatalf("policy readback failed: %v", err)
	}
	certProv, err := authority.ProvisionerToCertificates(reloaded)
	if err != nil {
		t.Fatal(err)
	}
	ap := certProv.(*provisioner.ACME)
	if !ap.Options.X509.AllowWildcardNames || len(ap.Options.X509.DeniedNames.CommonNames) != 1 {
		t.Fatal("provisioner options lost restrictions")
	}
	if err := ap.Init(provisioner.Config{Claims: config.GlobalProvisionerClaims}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"good.example.org", "bad.example.org"} {
		err := ap.AuthorizeOrderIdentifier(ctx, provisioner.ACMEIdentifier{Type: provisioner.DNS, Value: name})
		if (err != nil) != (name == "bad.example.org") {
			t.Errorf("unexpected authorization for %q: %v", name, err)
		}
	}
}

func TestScopedPolicyExternalAccount(t *testing.T) {
	ctx, _, p := localProvisionerContext(t)
	store := newEABAdminTestStore(t)
	ctx = acme.NewDatabaseContext(ctx, store)
	key, err := store.CreateExternalAccountKey(ctx, p.Id, "ref")
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte(base64.StdEncoding.EncodeToString(key.HmacKey))
	responder := NewPolicyAdminResponder()
	call := func(ctx context.Context, selector map[string]string, method, body string, want int) []byte {
		t.Helper()
		handlers := map[string]http.HandlerFunc{
			"POST":   responder.CreateACMEAccountPolicy,
			"GET":    responder.GetACMEAccountPolicy,
			"PUT":    responder.UpdateACMEAccountPolicy,
			"DELETE": responder.DeleteACMEAccountPolicy,
		}
		handler := requireScopedPolicyAdmin(requireEABEnabled(loadExternalAccountKey(handlers[method])))
		status, header, response := callEABAdmin(t, handler, ctx, method, "/admin/acme/policy/test", body, selector)
		if status != want || header.Get("Cache-Control") != "no-store" || bytes.Contains(response, secret) {
			t.Fatalf("%s response status %d (want %d), redaction or cache policy mismatch", method, status, want)
		}
		return response
	}
	id := map[string]string{"keyID": key.ID}
	ref := map[string]string{"reference": "ref"}
	ordinary := linkedca.NewContextWithAdmin(ctx, &linkedca.Admin{Type: linkedca.Admin_ADMIN})
	call(ordinary, id, "GET", "", 401)
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		handler := requireAuthorityPolicyWriter(responder.UpdateAuthorityPolicy)
		status, _, _ := callEABAdmin(t, handler, ordinary, method, "/admin/policy", "", nil)
		if status != 401 {
			t.Fatalf("ordinary administrator mutated authority policy via %s", method)
		}
	}
	disable := proto.Clone(p).(*linkedca.Provisioner)
	disable.Details.GetACME().RequireEab = false
	local := admin.MustFromContext(ctx).(*adminDB.DB)
	for _, actor := range []context.Context{ordinary, ctx} {
		if err := local.ValidateScopedPolicyUpdate(withEABDisableCheck(actor), disable); err == nil {
			t.Fatal("disabling EAB with an active key was allowed")
		}
	}
	foreign := proto.Clone(p).(*linkedca.Provisioner)
	foreign.Id = "other"
	call(linkedca.NewContextWithProvisioner(ctx, foreign), id, "GET", "", 404)
	call(ctx, nil, "GET", "", 400)
	call(ctx, id, "POST", strings.Repeat(" ", maxEABPolicyRequestBytes)+"{}", 400)
	for _, body := range []string{
		`{}`,
		`{"x509":{}}`,
		`{"x509":{"allowWildcardNames":true}}`,
		`{"x509":{"deny":{"ips":["invalid"]}}}`,
		`{"x509":{"deny":{"emails":["a@example.org"]}}}`,
		`{"x509":{},"ssh":{"host":{"deny":{"principals":["root"]}}}}`,
	} {
		call(ctx, id, "POST", body, 400)
	}
	for _, selector := range []map[string]string{id, ref} {
		call(ctx, selector, "GET", "", 404)
		const first = `{"x509":{"allow":{"dns":["good.example.org"]}}}`
		call(ctx, selector, "POST", first, 201)
		call(ctx, selector, "POST", first, 409)
		if !bytes.Contains(call(ctx, selector, "GET", "", 200), []byte("good.example.org")) {
			t.Fatal("policy not persisted")
		}
		call(ctx, selector, "PUT", `{"x509":{"deny":{"ips":["192.0.2.1"]}}}`, 200)
		if !bytes.Contains(call(ctx, selector, "GET", "", 200), []byte("192.0.2.1")) {
			t.Fatal("policy not updated")
		}
		if err := saveAccountPolicy(context.WithValue(ctx, accountPolicyKey{}, (*acme.Policy)(nil)), p.Id, key); err == nil {
			t.Fatal("stale deletion accepted")
		}
		call(ctx, selector, "DELETE", "", 200)
		call(ctx, selector, "GET", "", 404)
	}
	after, err := store.GetExternalAccountKey(ctx, p.Id, key.ID)
	if err != nil || !bytes.Equal(key.HmacKey, after.HmacKey) || after.Policy != nil {
		t.Fatal("unexpected key state")
	}
	if err := store.DeleteExternalAccountKey(ctx, p.Id, key.ID); err != nil {
		t.Fatal(err)
	}
	if err := local.ValidateScopedPolicyUpdate(withEABDisableCheck(ctx), disable); err != nil {
		t.Fatal(err)
	}
}
