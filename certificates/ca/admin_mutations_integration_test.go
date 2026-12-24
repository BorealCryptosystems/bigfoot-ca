// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	adminAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/api"
	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/encoding/protojson"
)

func exerciseAdminMutations(t *testing.T, admin, other *AdminClient, cli, origin, acmeOrigin, root, cert, key, password string) {
	t.Helper()
	check := func(stage string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %T", stage, err)
		}
	}
	const name = "binding-test"
	const reference = "fixture-reference"
	resource := &linkedca.Provisioner{
		Name: name,
		Type: linkedca.Provisioner_ACME,
		Details: &linkedca.ProvisionerDetails{
			Data: &linkedca.ProvisionerDetails_ACME{ACME: &linkedca.ACMEProvisioner{RequireEab: true}},
		},
	}
	if _, err := other.CreateProvisioner(resource); err == nil {
		t.Fatal("non-administrator created provisioner")
	}
	created, err := admin.CreateProvisioner(resource)
	check("create provisioner", err)
	if created.Id == "" || created.Name != name || !created.GetDetails().GetACME().GetRequireEab() {
		t.Fatal("provisioner creation mismatch")
	}
	probe := func() *linkedca.Provisioner {
		t.Helper()
		p, err := admin.GetProvisioner(WithProvisionerName(name))
		check("read provisioner", err)
		if p.Id != created.Id {
			t.Fatal("wrong provisioner")
		}
		return p
	}
	exerciseWebhookAdministration(t, admin, other, name, probe)
	createKey := &adminAPI.CreateExternalAccountKeyRequest{Reference: reference}
	if _, err := other.CreateExternalAccountKey(name, createKey); err == nil {
		t.Fatal("non-administrator created EAB")
	}
	entry, err := admin.CreateExternalAccountKey(name, createKey)
	check("create binding", err)
	if entry.Id == "" || entry.Reference != reference || len(entry.HmacKey) == 0 || entry.Provisioner != created.Id {
		t.Fatal("incorrect EAB response")
	}
	clear(entry.HmacKey)
	for _, selector := range []string{"", reference} {
		list, err := admin.GetExternalAccountKeysPaginate(name, selector)
		check("read bindings", err)
		if len(list.EAKs) != 1 || list.EAKs[0].Id != entry.Id || list.EAKs[0].Reference != reference || len(list.EAKs[0].HmacKey) != 0 {
			t.Fatal("incorrect or unredacted EAB listing")
		}
	}
	for _, tc := range []struct {
		name    string
		pager   string
		noPager bool
	}{
		{name: "without configured pager"},
		{name: "explicitly disabled pager", pager: "invalid pager", noPager: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"ca", "acme", "eab", "list", "--ca-url=" + origin, "--root=" + root, "--admin-cert=" + cert, "--admin-key=" + key, "--admin-password-file=" + password, "--limit=1"}
			if tc.noPager {
				args = append(args, "--no-pager")
			}
			cmd := exec.CommandContext(t.Context(), cli, append(args, name)...)
			cmd.Env = append(cmd.Environ(), "PAGER="+tc.pager)
			output, err := cmd.Output()
			if err != nil {
				t.Fatalf("CLI binding listing: %T", err)
			}
			if !bytes.Contains(output, []byte(entry.Id)) || !bytes.Contains(output, []byte(reference)) || !bytes.Contains(output, []byte("*****")) || bytes.Contains(output, []byte(base64.RawURLEncoding.EncodeToString(entry.HmacKey))) {
				t.Fatal("wrong or unmasked CLI binding listing")
			}
		})
	}
	selected := probe()
	selected.GetDetails().GetACME().RequireEab = false
	if err := admin.UpdateProvisioner(name, selected); err == nil || !probe().GetDetails().GetACME().RequireEab {
		t.Fatal("binding protection lost")
	}
	deny := func(dns string) *linkedca.Policy {
		return &linkedca.Policy{X509: &linkedca.X509Policy{Deny: &linkedca.X509Names{Dns: []string{dns}}}}
	}
	verify := func(stage string, p *linkedca.Policy, err error, host string) {
		t.Helper()
		check(stage, err)
		if names := p.GetX509().GetDeny().GetDns(); len(names) != 1 || names[0] != host {
			t.Fatalf("%s policy mismatch", stage)
		}
	}
	view := func(scope, host string, selectors ...string) {
		t.Helper()
		args := []string{"ca", "policy", scope, "view", "--ca-url=" + origin, "--root=" + root, "--admin-cert=" + cert, "--admin-key=" + key, "--admin-password-file=" + password}
		out, err := exec.CommandContext(t.Context(), cli, append(args, selectors...)...).Output()
		check("CLI policy view "+scope, err)
		if !bytes.Contains(out, []byte(host)) {
			t.Fatalf("CLI %s policy mismatch", scope)
		}
	}
	const before = "before.example.org"
	const authorityDNS = "authority.example.org"
	const provisionerDNS = "scoped.example.org"
	const accountDNS = "account.example.org"
	if _, err := other.CreateAuthorityPolicy(deny(before)); err == nil {
		t.Fatal("non-admin changed authority policy")
	}
	role, err := admin.CreateAdmin(&adminAPI.CreateAdminRequest{
		Subject:     "other.local",
		Provisioner: "baseline",
		Type:        linkedca.Admin_ADMIN,
	})
	check("create limited administrator", err)
	if _, err := other.GetAdmin(role.Id); err != nil {
		t.Fatal("limited administrator identity was not active")
	}
	if _, err := other.CreateAuthorityPolicy(deny(before)); err == nil {
		t.Fatal("limited administrator changed authority policy")
	}
	if _, err := other.CreateProvisionerPolicy(name, deny(before)); err == nil {
		t.Fatal("limited administrator changed another provisioner policy")
	}
	if _, err := other.CreateACMEPolicy(name, reference, "", deny(before)); err == nil {
		t.Fatal("limited administrator changed account policy")
	}
	if _, err := other.GetExternalAccountKeysPaginate(name, reference); err == nil {
		t.Fatal("limited administrator read foreign binding")
	}
	check("remove limited administrator", admin.RemoveAdmin(role.Id))
	if _, err := other.GetAdmin(role.Id); err == nil {
		t.Fatal("deleted administrator kept access")
	}

	p, err := admin.CreateAuthorityPolicy(deny(before))
	verify("create authority", p, err, before)
	p, err = admin.UpdateAuthorityPolicy(deny(authorityDNS))
	verify("update authority", p, err, authorityDNS)
	p, err = admin.GetAuthorityPolicy()
	verify("read authority", p, err, authorityDNS)
	view("authority", authorityDNS)
	p, err = admin.CreateProvisionerPolicy("acme", deny(before))
	verify("create provisioner policy", p, err, before)
	p, err = admin.UpdateProvisionerPolicy("acme", deny(provisionerDNS))
	verify("update provisioner policy", p, err, provisionerDNS)
	p, err = admin.GetProvisionerPolicy("acme")
	verify("read provisioner policy", p, err, provisionerDNS)
	view("provisioner", provisionerDNS, "--provisioner=acme")
	if _, err := other.GetProvisionerPolicy("acme"); err == nil {
		t.Fatal("unauthorized provisioner policy read")
	}
	for _, selector := range []struct{ ref, id, flag string }{
		{reference, "", "--eab-key-reference=" + reference},
		{"", entry.Id, "--eab-key-id=" + entry.Id},
	} {
		if _, err := other.CreateACMEPolicy(name, selector.ref, selector.id, deny(before)); err == nil {
			t.Fatal("unauthorized ACME policy write")
		}
		p, err = admin.CreateACMEPolicy(name, selector.ref, selector.id, deny(before))
		verify("create account policy", p, err, before)
		p, err = admin.UpdateACMEPolicy(name, selector.ref, selector.id, deny(accountDNS))
		verify("update account policy", p, err, accountDNS)
		p, err = admin.GetACMEPolicy(name, selector.ref, selector.id)
		verify("read account policy", p, err, accountDNS)
		if _, err := admin.GetACMEPolicy(name, reference, entry.Id); err == nil {
			t.Fatal("ambiguous EAB selector accepted")
		}
		view("acme", accountDNS, "--provisioner="+name, selector.flag)
		check("remove account policy", admin.RemoveACMEPolicy(name, selector.ref, selector.id))
		if _, err := admin.GetACMEPolicy(name, selector.ref, selector.id); err == nil {
			t.Fatal("removed account policy visible")
		}
	}
	check("remove binding", admin.RemoveExternalAccountKey(name, entry.Id))
	if _, err := admin.GetExternalAccountKeysPaginate(name, reference); err == nil {
		t.Fatal("removed binding visible")
	}
	check("update after binding removal", admin.UpdateProvisioner(name, selected))
	if probe().GetDetails().GetACME().GetRequireEab() {
		t.Fatal("binding still required")
	}
	check("remove provisioner", admin.RemoveProvisioner(WithProvisionerName(name)))
	if _, err := admin.GetProvisioner(WithProvisionerName(name)); err == nil {
		t.Fatal("removed provisioner visible")
	}
	client, err := NewACMEClient(acmeOrigin+"/acme/acme/directory", nil, WithRootFile(root))
	check("register", err)
	order := func(host string, allowed bool) {
		t.Helper()
		_, err := client.NewOrder([]byte(`{"identifiers":[{"type":"dns","value":"` + host + `"}]}`))
		var problem *acme.Error
		if allowed {
			check("allowed ACME request", err)
		} else if !errors.As(err, &problem) || !strings.HasSuffix(problem.Type, ":rejectedIdentifier") {
			t.Fatalf("policy did not deny order: %T", err)
		}
	}
	order(before, true)
	order(authorityDNS, false)
	order(provisionerDNS, false)
	check("remove provisioner policy", admin.RemoveProvisionerPolicy("acme"))
	order(provisionerDNS, true)
	order(authorityDNS, false)
	check("remove authority policy", admin.RemoveAuthorityPolicy())
	order(authorityDNS, true)
	t.Log("verified provisioner CRUD, protected EAB, scoped policies by both selectors and ACME enforcement")
}

func exerciseWebhookAdministration(t *testing.T, admin, other *AdminClient, name string, probe func() *linkedca.Provisioner) {
	t.Helper()
	hook := &linkedca.Webhook{Name: "review", Kind: linkedca.Webhook_AUTHORIZING, Url: "https://127.0.0.1/first"}
	if _, err := other.CreateProvisionerWebhook(name, hook); err == nil {
		t.Fatal("unauthorized webhook creation")
	}
	saved, err := admin.CreateProvisionerWebhook(name, hook)
	if err != nil || saved.Id == "" || saved.Secret == "" || saved.Name != hook.Name {
		t.Fatalf("create webhook: %T", err)
	}
	if _, err := admin.CreateProvisionerWebhook(name, hook); err == nil {
		t.Fatal("duplicate webhook created")
	}
	hook.Url = "https://127.0.0.1/second"
	data, err := protojson.Marshal(hook)
	if err != nil {
		t.Fatal(err)
	}
	target := admin.endpoint.ResolveReference(&url.URL{Path: "/admin/provisioners/" + name + "/webhooks/different"})
	token, err := admin.generateAdminToken(target)
	if err != nil {
		t.Fatal("administrative credential unavailable")
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, target.String(), bytes.NewReader(data))
	if err != nil {
		t.Fatal("invalid webhook update fixture")
	}
	req.Header.Set("Authorization", token)
	res, err := admin.client.Do(req)
	if err != nil {
		t.Fatal("webhook transport unavailable")
	}
	if err := res.Body.Close(); err != nil || res.StatusCode != http.StatusBadRequest {
		t.Fatal("mismatched webhook route accepted")
	}
	before := probe().Webhooks
	if len(before) != 1 || before[0].Url != saved.Url {
		t.Fatal("rejected update took effect")
	}
	changed, err := admin.UpdateProvisionerWebhook(name, hook)
	if err != nil || changed.Id != saved.Id || changed.Secret != "" || changed.Url != hook.Url {
		t.Fatalf("update webhook: %T", err)
	}
	after := probe().Webhooks
	if len(after) != 1 || after[0].Url != hook.Url || after[0].Id != saved.Id {
		t.Fatal("webhook not updated")
	}
	if err := admin.DeleteProvisionerWebhook(name, hook.Name); err != nil || len(probe().Webhooks) != 0 {
		t.Fatal("webhook not removed")
	}
	t.Log("verified webhook creation, path binding, readback and removal without notification")
}
