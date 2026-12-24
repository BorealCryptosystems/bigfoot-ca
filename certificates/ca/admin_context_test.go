// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"errors"
	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestAdminContextBeforeCredentials(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// A cancelled call must not inspect credentials or start the transport.
	var c *AdminClient
	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: expected cancellation, got %v", name, err)
		}
	}
	var err error
	err = c.IsEnabledWithContext(ctx)
	check("IsEnabled", err)
	_, err = c.GetAdminsPaginateWithContext(ctx)
	check("GetAdminsPaginate", err)
	_, err = c.GetAdminsWithContext(ctx)
	check("GetAdmins", err)
	_, err = c.CreateAdminWithContext(ctx, nil)
	check("CreateAdmin", err)
	err = c.RemoveAdminWithContext(ctx, "item")
	check("RemoveAdmin", err)
	_, err = c.UpdateAdminWithContext(ctx, "item", nil)
	check("UpdateAdmin", err)
	_, err = c.GetProvisionerWithContext(ctx)
	check("GetProvisioner", err)
	_, err = c.GetProvisionersPaginateWithContext(ctx)
	check("GetProvisionersPaginate", err)
	_, err = c.GetProvisionersWithContext(ctx)
	check("GetProvisioners", err)
	err = c.RemoveProvisionerWithContext(ctx)
	check("RemoveProvisioner", err)
	_, err = c.CreateProvisionerWithContext(ctx, nil)
	check("CreateProvisioner", err)
	err = c.UpdateProvisionerWithContext(ctx, "item", nil)
	check("UpdateProvisioner", err)
	_, err = c.GetExternalAccountKeysPaginateWithContext(ctx, "item", "item")
	check("GetExternalAccountKeysPaginate", err)
	_, err = c.CreateExternalAccountKeyWithContext(ctx, "item", nil)
	check("CreateExternalAccountKey", err)
	err = c.RemoveExternalAccountKeyWithContext(ctx, "item", "item")
	check("RemoveExternalAccountKey", err)
	_, err = c.GetAuthorityPolicyWithContext(ctx)
	check("GetAuthorityPolicy", err)
	_, err = c.CreateAuthorityPolicyWithContext(ctx, nil)
	check("CreateAuthorityPolicy", err)
	_, err = c.UpdateAuthorityPolicyWithContext(ctx, nil)
	check("UpdateAuthorityPolicy", err)
	err = c.RemoveAuthorityPolicyWithContext(ctx)
	check("RemoveAuthorityPolicy", err)
	_, err = c.GetProvisionerPolicyWithContext(ctx, "item")
	check("GetProvisionerPolicy", err)
	_, err = c.CreateProvisionerPolicyWithContext(ctx, "item", nil)
	check("CreateProvisionerPolicy", err)
	_, err = c.UpdateProvisionerPolicyWithContext(ctx, "item", nil)
	check("UpdateProvisionerPolicy", err)
	err = c.RemoveProvisionerPolicyWithContext(ctx, "item")
	check("RemoveProvisionerPolicy", err)
	_, err = c.GetACMEPolicyWithContext(ctx, "item", "item", "item")
	check("GetACMEPolicy", err)
	_, err = c.CreateACMEPolicyWithContext(ctx, "item", "item", "item", nil)
	check("CreateACMEPolicy", err)
	_, err = c.UpdateACMEPolicyWithContext(ctx, "item", "item", "item", nil)
	check("UpdateACMEPolicy", err)
	err = c.RemoveACMEPolicyWithContext(ctx, "item", "item", "item")
	check("RemoveACMEPolicy", err)
	_, err = c.CreateProvisionerWebhookWithContext(ctx, "item", nil)
	check("CreateProvisionerWebhook", err)
	_, err = c.UpdateProvisionerWebhookWithContext(ctx, "item", nil)
	check("UpdateProvisionerWebhook", err)
	err = c.DeleteProvisionerWebhookWithContext(ctx, "item", "item")
	check("DeleteProvisionerWebhook", err)
	_, err = c.GetAdminWithContext(ctx, "item")
	check("GetAdmin", err)
	if _, err = c.GetAdminsWithContext(nil); err == nil {
		t.Fatal("nil context accepted")
	}
}
func TestAdminSegment(t *testing.T) {
	for _, s := range []string{"", ".", "..", "../wrong", "bad/route", "a%2fb", "a\\b", "x\n"} {
		if validAdminSegment(s) {
			t.Fatal("accepted invalid path component")
		}
	}
	if !validAdminSegment("team identity@example.com") {
		t.Fatal("rejected valid name")
	}
}

func TestUnrestrictedProvisionerReceiptIdentity(t *testing.T) {
	request := &linkedca.Provisioner{Name: "admin", Id: "1", AuthorityId: "a", Type: linkedca.Provisioner_OIDC}
	if err := verifyProfileResponse(request, request); err != nil {
		t.Fatal(err)
	}
	for field, mutate := range map[string]func(*linkedca.Provisioner){
		"name":      func(p *linkedca.Provisioner) { p.Name = "other" },
		"type":      func(p *linkedca.Provisioner) { p.Type = linkedca.Provisioner_ACME },
		"id":        func(p *linkedca.Provisioner) { p.Id = "2" },
		"authority": func(p *linkedca.Provisioner) { p.AuthorityId = "b" },
	} {
		reply := proto.Clone(request).(*linkedca.Provisioner)
		mutate(reply)
		if verifyProfileResponse(request, reply) == nil {
			t.Fatalf("wrong %s accepted", field)
		}
	}
}
