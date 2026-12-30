// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/x509"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

func TestIssuerRuntimeOIDCAttachment(t *testing.T) {
	f := newRuntimeFixture(t, []scopedKey{newScopedKey(t, "oidc")}, []string{"http://issuer.test/crl"})
	candidate := f.propose(t, []decision.IssuerState{decision.Active}, func(spec *registry.RevisionSpec, policies *authority.IssuerPolicies) {
		spec.Bindings = []registry.IssuerBinding{{Protocol: registry.Native, Provisioner: "users", Fixed: f.paths[0].Generation}}
		scope := decision.Scope{Generation: f.paths[0].Generation, Signer: f.keys[0].alg,
			Protocol: decision.Native, Provisioner: "users", Population: "all",
			Subject: decision.Profile{Algorithm: f.keys[0].alg, Usage: x509.KeyUsageDigitalSignature}}
		policies.Certificates = []decision.Policy{{Scope: scope, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted}}
		policies.Revocation = []authority.RevocationGrant{{Token: true, Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}}}
	})
	// A generic offline runtime has not yet been told which adapter owns users.
	require.NoError(t, f.r.Prepublish(t.Context(), permit(candidate, authority.PublishCandidate), candidate, f.refs[0]))
	_, err := f.r.Activate(t.Context(), permit(candidate, authority.ChangeRevision), candidate)
	require.NoError(t, err)
	cfg := &config.Config{AuthorityConfig: &config.AuthConfig{Provisioners: provisioner.List{
		&provisioner.OIDC{Type: "OIDC", Name: "users", ClientID: "users"},
	}}}
	_, err = authority.NewEmbedded(authority.WithConfig(cfg), authority.WithIssuerRuntime(f.r))
	var coverage *registry.RevocationCoverageError
	require.ErrorAs(t, err, &coverage)
	require.Equal(t, "oidc-requires-certificate-holder-revocation", coverage.Losses[0].Reason)
}
