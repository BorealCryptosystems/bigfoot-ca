// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/proto"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
)

func checkAdminPolicyConflicts(t *testing.T, client *AdminClient, cli, home string, args func(string, ...string) []string, inherited *linkedca.Provisioner) func() {
	t.Helper()
	requireConflict := func(err error, reason, operation string) {
		t.Helper()
		var problem *AdminClientError
		if !errors.As(err, &problem) || problem.Type != admin.ErrorBadRequestType.String() || problem.Conflict == nil || problem.Conflict.Reason != reason || problem.Conflict.Operation != operation || problem.Conflict.Provisioner != "" {
			t.Fatalf("missing policy decision for %s/%s: %v", reason, operation, err)
		}
	}
	read := func(name string) *linkedca.Provisioner {
		t.Helper()
		value, err := client.GetProvisionerWithContext(t.Context(), WithProvisionerName(name))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	checkAbsent := func(name string) {
		t.Helper()
		if _, err := client.GetProvisionerWithContext(t.Context(), WithProvisionerName(name)); err == nil {
			t.Fatal("failed creation persisted")
		}
	}
	const acme = "selection"
	ac := &linkedca.Provisioner{
		Name: acme, Type: linkedca.Provisioner_ACME,
		Details: &linkedca.ProvisionerDetails{Data: &linkedca.ProvisionerDetails_ACME{ACME: &linkedca.ACMEProvisioner{
			SignaturePolicy: &linkedca.SignaturePolicy{AllowedProfiles: []string{"ECDSA", "RSA"}, AllowedKeyUsages: &linkedca.StringRestriction{Values: []string{"digitalSignature"}}},
		}}},
	}
	_, err := client.CreateProvisionerWithContext(t.Context(), ac)
	requireConflict(err, "rsa_key_encipherment_required", "issue")
	checkAbsent(acme)
	admin.SignaturePolicy(ac).AllowedKeyUsages.Values = append(admin.SignaturePolicy(ac).AllowedKeyUsages.Values, "keyEncipherment")
	persisted, err := client.CreateProvisionerWithContext(t.Context(), ac)
	if err != nil {
		t.Fatal(err)
	}
	bad := proto.Clone(persisted).(*linkedca.Provisioner)
	admin.SignaturePolicy(bad).AllowedKeyUsages.Values = []string{"digitalSignature"}
	requireConflict(client.UpdateProvisionerWithContext(t.Context(), acme, bad), "rsa_key_encipherment_required", "issue")
	if inherited.GetClaims() == nil || inherited.Claims.DisableRenewal != nil {
		t.Fatal("CLI synthesized a renewal override")
	}

	const name = "override"
	policy := filepath.Join(home, "renew-policy.json")
	if err := os.WriteFile(policy, []byte(`{"allowedProfiles":["ECDSA"],"allowedOperations":["issue","renew","rekey"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(success bool, action string, options ...string) []byte {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), cli, args(action, options...)...).Output()
		if (err == nil) != success {
			t.Fatalf("unexpected CLI %s result: %v", action, err)
		}
		return out
	}
	add := []string{"--type=X5C", "--x5c-roots=" + filepath.Join(home, "certs", "root_ca.crt"), "--signature-policy=" + policy}
	run(false, "add", append(add, name)...)
	checkAbsent(name)
	run(true, "add", append(add, "--disable-renewal=false", name)...)
	current := read(name)
	if current.Claims == nil || current.Claims.DisableRenewal == nil || current.Claims.GetDisableRenewal() || admin.ProfileRevision(current) == "" {
		t.Fatal("explicit false absent from stored override")
	}
	for _, operation := range []string{"renew", "rekey"} {
		for _, value := range []*bool{nil, new(true)} {
			candidate := proto.Clone(current).(*linkedca.Provisioner)
			candidate.Claims.DisableRenewal = value
			admin.SignaturePolicy(candidate).AllowedOperations.Values = []string{"issue", operation}
			requireConflict(client.UpdateProvisionerWithContext(t.Context(), name, candidate), "renewal_disabled", operation)
			if !proto.Equal(current, read(name)) {
				t.Fatal("refusal changed the stored claims or revision")
			}
		}
	}
	run(false, "update", "--disable-renewal=true", name)
	run(false, "update", "--reset-disable-renewal", name)
	if !proto.Equal(current, read(name)) {
		t.Fatal("conflicting reset changed the renewal override or revision")
	}
	const resetName = "reset-override"
	run(true, "add", "--type=ACME", "--disable-renewal=true", "--force-cn", resetName)
	run(false, "update", "--reset-disable-renewal", "--disable-renewal=false", resetName)
	if !read(resetName).GetClaims().GetDisableRenewal() {
		t.Fatal("ambiguous reset changed the stored override")
	}
	run(true, "update", "--disable-renewal=false", resetName)
	if value := read(resetName).GetClaims(); value == nil || value.DisableRenewal == nil || *value.DisableRenewal {
		t.Fatal("expected explicit false before reset")
	}
	run(true, "update", "--reset-disable-renewal", resetName)
	receipt := proto.Clone(current).(*linkedca.Provisioner)
	if err := admin.SetProfileReceipt(receipt, admin.ProfileRevision(current)+"-next"); err != nil {
		t.Fatal(err)
	}
	if err := verifyProfileResponse(current, receipt); err != nil {
		t.Fatalf("valid receipt: %v", err)
	}
	receipt.Claims.DisableRenewal = nil
	if verifyProfileResponse(current, receipt) == nil {
		t.Fatal("accepted a receipt without the submitted override")
	}
	return func() {
		t.Helper()
		if !proto.Equal(current, read(name)) || !proto.Equal(persisted, read(acme)) {
			t.Fatal("rejected write changed persisted profile")
		}
		reset := read(resetName)
		if (reset.Claims != nil && reset.Claims.DisableRenewal != nil) || !reset.GetDetails().GetACME().GetForceCn() {
			t.Fatal("reset did not preserve inheritance and unrelated settings")
		}
		var listing []struct {
			Name           string
			Revision       string
			DisableRenewal *bool
		}
		if err := json.Unmarshal(run(true, "list", "--admin"), &listing); err != nil {
			t.Fatal(err)
		}
		var absent, overridden bool
		for _, row := range listing {
			switch row.Name {
			case name:
				overridden = row.Revision == admin.ProfileRevision(current) && row.DisableRenewal != nil && !*row.DisableRenewal
			case inherited.Name:
				absent = row.DisableRenewal == nil
			}
		}
		if !absent || !overridden {
			t.Fatal("CLI lost the renewal claim or revision")
		}
	}
}
