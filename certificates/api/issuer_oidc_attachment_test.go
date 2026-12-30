// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/x509"
	"testing"
	"time"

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
	head, err := f.s.CurrentRevision()
	require.NoError(t, err)
	require.NoError(t, f.r.Close())
	f.r, err = authority.NewIssuerRuntime(f.s, f.g, time.Hour, LocalCRLReader, cfg.AuthorityConfig.Provisioners)
	require.NoError(t, err)
	candidate.Keys = f.catalog(t, 1)
	candidate.Activation.Expected = head
	_, err = f.r.Reopen(t.Context(), permit(candidate, authority.ReopenRevision), candidate)
	require.ErrorAs(t, err, &coverage)
	_, err = f.r.Current()
	require.ErrorIs(t, err, registry.ErrMissing)
	unchanged, err := f.s.CurrentRevision()
	require.NoError(t, err)
	require.Equal(t, head, unchanged)

	// An operator may correct an existing policy through the offline SDK.
	// The old revision is never attached to a serving authority. No certificate
	// is issued and the ordinary approval/activation checks remain in force.
	require.NoError(t, f.r.Close())
	f.r, err = authority.NewIssuerRuntime(f.s, f.g, time.Hour, LocalCRLReader)
	require.NoError(t, err)
	_, err = f.r.Reopen(t.Context(), permit(candidate, authority.ReopenRevision), candidate)
	require.NoError(t, err)
	corrected := f.propose(t, []decision.IssuerState{decision.Active}, func(spec *registry.RevisionSpec, policies *authority.IssuerPolicies) {
		spec.Bindings = []registry.IssuerBinding{{Protocol: registry.Native, Provisioner: "users", Fixed: f.paths[0].Generation}}
		policies.Certificates = candidate.Policies.Certificates
		grant := candidate.Policies.Revocation[0]
		grant.Self = true
		policies.Revocation = []authority.RevocationGrant{grant}
	})
	_, err = f.r.Activate(t.Context(), permit(corrected, authority.ChangeRevision), corrected)
	require.NoError(t, err)
	head, err = f.s.CurrentRevision()
	require.NoError(t, err)
	require.NoError(t, f.r.Close())
	f.r, err = authority.NewIssuerRuntime(f.s, f.g, time.Hour, LocalCRLReader, cfg.AuthorityConfig.Provisioners)
	require.NoError(t, err)
	corrected.Keys = f.catalog(t, 1)
	corrected.Activation.Expected = head
	_, err = f.r.Reopen(t.Context(), permit(corrected, authority.ReopenRevision), corrected)
	require.NoError(t, err)

}
