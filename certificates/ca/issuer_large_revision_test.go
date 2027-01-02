// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func TestIssuerLargeAdministrationCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseIssuerAdministration(t, false, binary, issuerAdminTestOptions{largeRevision: true})
}

// Preview through authenticated HTTP and SDK, activate once with the actual
// CLI, then compare the active selection across all three interfaces.
func checkLargeAdmin(t *testing.T, actor, reader issuerAPIClient, activation registry.Activation, principals []registry.Digest) {
	t.Helper()
	selection := map[string]any{"authority": activation.Authority, "epoch": activation.Epoch,
		"expectedRevision": activation.Expected.Number, "candidate": hex.EncodeToString(activation.Candidate[:])}
	check := func(raw []byte) {
		t.Helper()
		require.Greater(t, len(raw), 4<<20)
		var view authority.RevisionView
		require.NoError(t, json.Unmarshal(raw, &view))
		require.Equal(t, 50000, view.MaxPopulationPrincipals)
		require.Equal(t, selection["candidate"], view.Candidate)
		require.Len(t, view.Bindings, 2)
		require.Equal(t, "operations", view.Bindings[1].Population)
		require.Len(t, view.Bindings[1].Principals, 40000)
		for _, i := range []int{0, 20000, 39999} {
			require.Equal(t, principals[i], view.Bindings[1].Principals[i])
		}
	}
	for _, sdk := range []bool{false, true} {
		caller := actor
		caller.binary = ""
		caller.sdk = sdk
		check(caller.call(t, "POST", "/issuer-revisions/validate", selection, 200))
	}
	reader.call(t, "POST", "/issuer-revisions/activate", selection, 403)
	actor.call(t, "POST", "/issuer-revisions/activate", selection, 200)
	check(reader.call(t, "GET", "/issuer-revisions/current", nil, 200))
	reader.binary = ""
	for _, sdk := range []bool{false, true} {
		reader.sdk = sdk
		check(reader.call(t, "GET", "/issuer-revisions/current", nil, 200))
	}
}

func TestIssuerLargePolicyDocument(t *testing.T) {
	exerciseIssuerAdministration(t, true, "", issuerAdminTestOptions{largePolicy: true})
}

// Use complete, distinct scopes and approved operation-specific exceptions,
// not whitespace or unrecognized fields that disappear during validation.
func addLargePolicy(t *testing.T, spec *registry.RevisionSpec, policy *authority.IssuerPolicies) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	key := func(label string) string {
		return fmt.Sprintf("%x%x%x", sha256.Sum256([]byte("a"+label)), sha256.Sum256([]byte("b"+label)), sha256.Sum256([]byte("c"+label)))
	}
	for i := range 890 {
		row := policy.Certificates[0]
		group := spec.Bindings[0]
		group.Population = key(fmt.Sprintf("population-%d", i))
		group.Principals = []registry.Digest{sha256.Sum256([]byte(group.Population))}
		spec.Bindings = append(spec.Bindings, group)
		row.Scope.Population = group.Population
		row.Global = decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Allow}
		row.CertificateSigning = decision.ByException
		for _, op := range []decision.Operation{decision.Issue, decision.Renew, decision.Rekey} {
			id := fmt.Sprintf("%s-%d", op, i)
			row.Exceptions = append(row.Exceptions, decision.Exception{
				Scope:         row.Scope,
				Operation:     op,
				Approved:      true,
				Owner:         key("owner-" + id),
				Reason:        key("reason-" + id),
				RiskReference: key("ref-" + id),
				ReviewAt:      now.Add(time.Hour),
				EndsAt:        now.Add(24 * time.Hour),
			})
		}
		policy.Certificates = append(policy.Certificates, row)
		right := policy.Revocation[0]
		right.Policy.Scope = row.Scope
		policy.Revocation = append(policy.Revocation, right)
	}
}

func checkLargePolicy(t *testing.T, actor, reader issuerAPIClient, store *registry.Store, activation registry.Activation, policy authority.IssuerPolicies) {
	t.Helper()
	raw, err := json.Marshal(policy)
	require.NoError(t, err)
	require.Greater(t, len(raw), 4<<20)
	t.Logf("logical policy bytes=%d approved digest=%x", len(raw), activation.Policy)
	selection := map[string]any{
		"authority":        activation.Authority,
		"epoch":            activation.Epoch,
		"expectedRevision": activation.Expected.Number,
		"candidate":        hex.EncodeToString(activation.Candidate[:]),
	}
	actor.call(t, "POST", "/issuer-revisions/validate", selection, 200)
	actor.call(t, "POST", "/issuer-revisions/activate", selection, 200)
	result := reader.call(t, "GET", "/issuer-revisions/current", nil, 200)
	var view authority.RevisionView
	require.NoError(t, json.Unmarshal(result, &view))
	require.Len(t, view.Bindings, len(policy.Certificates))
	for _, i := range []int{1, 445, 890} {
		require.Equal(t, policy.Certificates[i].Scope.Population, view.Bindings[i].Population)
		require.NotContains(t, string(result), policy.Certificates[i].Exceptions[0].RiskReference)
	}
	persisted, err := store.LoadPolicyDocument(activation.Candidate)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(raw), sha256.Sum256(persisted))
}
