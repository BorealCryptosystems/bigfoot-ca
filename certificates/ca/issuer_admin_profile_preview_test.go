// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

type acmeProfilePreviewCase struct {
	policy  *provisioner.SignaturePolicy
	want    int
	subject decision.Algorithm
}

func TestIssuerAdminProfilePreviewMatrix(t *testing.T) {
	for _, api := range []string{"HTTP", "SDK", "CLI"} {
		for _, tc := range []struct {
			name string
			acmeProfilePreviewCase
		}{
			{"implicit", acmeProfilePreviewCase{policy: nil, want: 1}},
			{"explicit-denial", acmeProfilePreviewCase{policy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"ML-DSA-65"}}, want: 1}},
			{"explicit-allow", acmeProfilePreviewCase{policy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA", "ML-DSA-65"}}, want: 0}},
			{"curve-denied", acmeProfilePreviewCase{policy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedECDSACurves: []string{"P-384"}}, want: 1}},
			{"curve-allowed", acmeProfilePreviewCase{policy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedECDSACurves: []string{"P-256"}}, want: 0}},
			{"size-denied", acmeProfilePreviewCase{policy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"RSA"}, AllowedRSABits: []uint32{3072}}, want: 1, subject: decision.Algorithm{Name: "RSA", Bits: 2048}}},
			{"size-allowed", acmeProfilePreviewCase{policy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"RSA"}, AllowedRSABits: []uint32{3072}}, want: 0, subject: decision.Algorithm{Name: "RSA", Bits: 3072}}},
			{"issue-denied", acmeProfilePreviewCase{policy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedOperations: []string{"revoke"}}, want: 1}},
			{"issue-allowed", acmeProfilePreviewCase{policy: &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedOperations: []string{"issue"}}, want: 0}},
		} {
			t.Run(api+"/"+tc.name, func(t *testing.T) {
				binary := ""
				if api == "CLI" {
					binary = os.Getenv("BIGFOOT_CLI_BIN")
					if binary == "" {
						t.Skip("requires the real CLI binary")
					}
				}
				exerciseIssuerAdministration(t, api == "SDK", binary, issuerAdminTestOptions{acmePreview: &tc.acmeProfilePreviewCase})
			})
		}
	}
}

// Use the same authenticated HTTP/SDK/CLI entry point as the administrative
// journey. The preview must not activate a candidate or broaden the adapter.
func exerciseACMEProfilePreview(t *testing.T, f issuerListenerFixture, management *authority.IssuerAdministration,
	actor, reader issuerAPIClient, spec registry.RevisionSpec, rules authority.IssuerPolicies, original transitionIssuer, provisionerID string, profileCase *acmeProfilePreviewCase,
) {
	t.Helper()
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	sources := []issuers.Source{original.source}
	selected := original
	want := 1
	if profileCase != nil {
		address, err := url.Parse(original.url)
		require.NoError(t, err)
		selected = makeTransitionIssuer(t, "preview", address.Host, true)
		selected.register(t, f.store)
		spec.Issuers = append(append([]registry.IssuerSpec{}, spec.Issuers...), selected.spec)
		rules.Publication = append(append([]authority.ListPolicy{}, rules.Publication...), listenerRules([]registry.IssuerSpec{selected.spec}).Publication...)
		sources = append(sources, selected.source)
		want = profileCase.want
	}
	spec.Bindings = append(append([]registry.IssuerBinding{}, spec.Bindings...), registry.IssuerBinding{
		Protocol: registry.ACME, Provisioner: provisionerID, Fixed: selected.spec.Path.Generation,
	})
	row := rules.Certificates[0]
	if profileCase != nil && profileCase.subject.Name != "" {
		row.Scope.Subject.Algorithm = profileCase.subject
	}
	row.Scope.Protocol = decision.ACME
	row.Scope.Provisioner = provisionerID
	row.Scope.Generation = selected.spec.Path.Generation
	row.Scope.Signer = selected.spec.Profile
	rules.Certificates = append(append([]decision.Policy{}, rules.Certificates...), row)
	grant := rules.Revocation[0]
	grant.Policy.Scope = row.Scope
	rules.Revocation = append(append([]authority.RevocationGrant{}, rules.Revocation...), grant)
	candidate, permit := f.prepareListener(t, spec, rules, sources)
	if profileCase != nil {
		require.NoError(t, f.service.Runtime().Prepublish(t.Context(), permit, candidate, selected.spec.CRLScope))
	}
	require.NoError(t, management.Stage(candidate))
	defer func() { require.NoError(t, management.Withdraw()) }()
	in := map[string]any{
		"authority": f.store.AuthorityID(), "epoch": f.store.Epoch(),
		"expectedRevision": head.Number, "candidate": hex.EncodeToString(candidate.Activation.Candidate[:]),
	}
	var view authority.RevisionView
	require.NoError(t, json.Unmarshal(actor.call(t, "POST", "/issuer-revisions/validate", in, 200), &view))
	require.Len(t, view.ACMEProfileWarnings, want)
	if want != 0 {
		require.Equal(t, row.Scope, view.ACMEProfileWarnings[0].Scope)
		require.Equal(t, "signature_profile_denied", view.ACMEProfileWarnings[0].Reason)
	}
	after, err := f.store.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, head, after, "preview must not activate its candidate")
	if profileCase != nil {
		actor.call(t, "POST", "/issuer-revisions/activate", in, 200)
	}
	for _, query := range []string{"", "?generation=" + original.spec.Path.Generation.String()} {
		var current authority.RevisionView
		require.NoError(t, json.Unmarshal(reader.call(t, "GET", "/issuer-revisions/current"+query, nil, 200), &current))
		require.Empty(t, current.ACMEProfileWarnings, "current-state reads do not preview candidate policies")
		if profileCase != nil {
			require.Equal(t, head.Number+1, current.Revision)
			require.Contains(t, current.Bindings, spec.Bindings[len(spec.Bindings)-1])
			require.Contains(t, current.Policies, row)
		}
	}
}
