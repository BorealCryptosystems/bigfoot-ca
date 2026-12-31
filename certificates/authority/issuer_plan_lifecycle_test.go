// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestGuidedIssuerLifecycle(t *testing.T) {
	now := time.Now().UTC()
	old, next := bindingIssuer(1), bindingIssuer(2)
	old.CRLScope = registry.Digest{3}
	id := old.Path.Generation
	scope := decision.Scope{
		Protocol: decision.Native, Provisioner: "issuance", Population: "all", Generation: id,
		Signer:  old.Profile,
		Subject: decision.Profile{Algorithm: old.Profile, Usage: x509.KeyUsageDigitalSignature},
	}
	row := decision.Policy{
		Scope: scope, Global: decision.Rights{Issue: decision.Allow, Renew: decision.Allow, Rekey: decision.Deny},
		CertificateSigning: decision.Permitted,
	}
	other := row
	other.Scope.Generation = next.Path.Generation
	revoke := decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow}}
	list := decision.Policy{
		Scope:  decision.Scope{Protocol: decision.Publisher, Provisioner: "publish", Population: "all", Generation: id, Signer: old.Profile},
		Issuer: decision.Rights{PublishCRL: decision.Allow}, CRLSigning: decision.Permitted,
	}
	policies := IssuerPolicies{
		Certificates:    []decision.Policy{row, other},
		Revocation:      []RevocationGrant{{Policy: revoke, Self: true}},
		Publication:     []ListPolicy{{Scope: old.CRLScope, Policy: list}},
		LifetimeSeconds: 3600,
	}
	ref, err := policies.Digest(now)
	require.NoError(t, err)
	base := registry.Proposal{
		Authority: uuid.New(), Epoch: 1, Expected: 1, Previous: registry.Digest{1}, Approval: registry.Digest{2},
		Policy: ref, Participants: []uuid.UUID{uuid.New()},
		Spec: registry.RevisionSpec{
			Issuers:  []registry.IssuerSpec{old, next},
			Bindings: []registry.IssuerBinding{{Provisioner: scope.Provisioner, Protocol: registry.Native, Fixed: id}},
		},
	}
	rights := decision.Rights{Issue: decision.Deny, Renew: decision.Allow, Rekey: decision.Deny}
	t.Run("provisioner", func(t *testing.T) {
		change := IssuerPlanChange{Action: "move", From: id, Adapter: provisioner.TypeJWK, Provisioner: scope.Provisioner, To: next.Path.Generation}
		q, _, e := change.Build(base, policies, now)
		require.NoError(t, e)
		for _, project := range []bool{false, true} {
			spec := q.Spec
			if project {
				spec = base.Spec
				change.To = uuid.Nil
				change.New = &registry.IssuerSpec{Profile: next.Profile}
			}
			prov := &provisioner.JWK{ID: scope.Provisioner}
			for _, p := range []provisioner.SignaturePolicy{
				{AllowedProfiles: []string{"ECDSA"}, AllowedOperations: []string{"revoke"}},
				{AllowedProfiles: []string{"RSA"}},
				{AllowedProfiles: []string{"ECDSA"}, AllowedECDSACurves: []string{"P-384"}},
			} {
				require.NoError(t, p.Validate(false))
				prov.SignaturePolicy = &p
				require.ErrorIs(t, change.CheckIssuance(spec, policies, prov, now), registry.ErrConflict)
			}
			prov.SignaturePolicy = &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}, AllowedECDSACurves: []string{"P-256"}}
			require.NoError(t, change.CheckIssuance(spec, policies, prov, now))
		}
	})
	t.Run("existing-target", func(t *testing.T) {
		for _, action := range []string{"move", "add", "default"} {
			t.Run(action, func(t *testing.T) {
				change := IssuerPlanChange{Action: action, Adapter: provisioner.TypeJWK, Provisioner: scope.Provisioner, To: next.Path.Generation}
				current := base
				if action == "move" {
					change.From = id
				}
				if action == "default" {
					current.Spec.Bindings = []registry.IssuerBinding{{Provisioner: scope.Provisioner, Protocol: registry.Native, Default: id, Allowed: []uuid.UUID{id, change.To}}}
				}
				_, _, err := change.Build(current, policies, now)
				require.NoError(t, err)
				for _, kind := range []string{"absent", "different population", "denied", "other protocol"} {
					t.Run(kind, func(t *testing.T) {
						p := policies
						dest := other
						switch kind {
						case "different population":
							dest.Scope.Population = "devices"
						case "denied":
							dest.Global.Issue = decision.Deny
						case "other protocol":
							dest.Scope.Protocol = decision.ACME
						}
						p.Certificates = []decision.Policy{row, dest}
						if kind == "absent" {
							p.Certificates = p.Certificates[:1]
						}
						proposal := current
						var err error
						proposal.Policy, err = p.Digest(now)
						require.NoError(t, err)
						_, _, err = change.Build(proposal, p, now)
						require.ErrorIs(t, err, registry.ErrConflict)
					})
				}
			})
		}
	})
	restrict := issuerLifecycle{generation: id, state: decision.Restricted}
	_, _, err = restrict.successor(base, policies, now)
	require.ErrorIs(t, err, registry.ErrConflict)
	unsigned := base
	unsigned.Approval = registry.Digest{}
	_, _, err = restrict.successor(unsigned, policies, now)
	require.ErrorIs(t, err, registry.ErrInvalid)
	restrict.residual = map[decision.Scope]decision.Rights{scope: rights}
	restricted, limited, err := restrict.successor(base, policies, now)
	require.NoError(t, err)
	require.Equal(t, decision.Active, base.Spec.Issuers[0].State)
	require.Equal(t, row, policies.Certificates[0])
	require.Equal(t, rights, limited.Certificates[0].Issuer)
	require.Equal(t, other, limited.Certificates[1])
	require.Equal(t, registry.Digest{}, restricted.Approval)
	require.NotEqual(t, base.Policy, restricted.Policy)
	forbidden := rights
	forbidden.Rekey = decision.Allow
	restrict.residual[scope] = forbidden
	_, _, err = restrict.successor(base, policies, now)
	require.ErrorIs(t, err, registry.ErrConflict)
	restricted.Approval = registry.Digest{4}
	stop := issuerLifecycle{generation: id, state: decision.RevocationOnly, reversible: true}
	_, _, err = stop.successor(restricted, limited, now)
	require.ErrorIs(t, err, registry.ErrConflict, "binding still selects the old issuer")
	retire := issuerLifecycle{generation: id, state: decision.Retired}
	restricted.Spec.Bindings = []registry.IssuerBinding{{Provisioner: scope.Provisioner, Protocol: registry.Native, Fixed: next.Path.Generation}}
	_, _, err = retire.successor(restricted, limited, now)
	require.ErrorIs(t, err, registry.ErrConflict, "direct retirement")
	restrict.residual[scope] = rights
	_, _, err = restrict.successor(restricted, limited, now)
	require.ErrorIs(t, err, registry.ErrConflict, "cannot restrict a second time")
	unbound := base
	unbound.Spec.Bindings = restricted.Spec.Bindings
	direct, directPolicies, err := stop.successor(unbound, policies, now)
	require.NoError(t, err)
	require.Equal(t, decision.RevocationOnly, direct.Spec.Issuers[0].State)
	require.Equal(t, []decision.Policy{other}, directPolicies.Certificates)
	require.Equal(t, policies.Revocation, directPolicies.Revocation)
	require.Equal(t, policies.Publication, directPolicies.Publication)
	withoutList := limited
	withoutList.Publication = nil
	withoutList.Revocation = nil
	missing := restricted
	missing.Spec.Issuers = []registry.IssuerSpec{restricted.Spec.Issuers[0], next}
	missing.Spec.Issuers[0].CRLScope = registry.Digest{}
	missing.Policy, err = withoutList.Digest(now)
	require.NoError(t, err)
	_, _, err = stop.successor(missing, withoutList, now)
	require.ErrorIs(t, err, registry.ErrConflict)
	revocation, remaining, err := stop.successor(restricted, limited, now)
	require.NoError(t, err)
	require.Equal(t, []uuid.UUID{id}, revocation.Reversible)
	require.Equal(t, []decision.Policy{other}, remaining.Certificates)
	require.Equal(t, policies.Revocation, remaining.Revocation)
	require.Equal(t, policies.Publication, remaining.Publication)
	revocation.Approval = registry.Digest{5}
	_, _, err = retire.successor(revocation, remaining, now)
	require.ErrorIs(t, err, registry.ErrInvalid, "absent attestations")
	retire.closure = registry.Closure{
		Generation: id, Certificates: registry.Digest{6}, Commitments: registry.Digest{7}, Publication: registry.Digest{8},
	}
	retired, final, err := retire.successor(revocation, remaining, now)
	require.NoError(t, err)
	require.Empty(t, retired.Reversible)
	require.Equal(t, old.Path, retired.Spec.Issuers[0].Path)
	require.Equal(t, decision.Retired, retired.Spec.Issuers[0].State)
	require.Equal(t, []registry.Closure{retire.closure}, retired.Closures)
	require.Empty(t, final.Revocation)
	require.Empty(t, final.Publication)
	require.Equal(t, []decision.Policy{other}, final.Certificates)
	require.Len(t, remaining.Publication, 1)
	retired.Approval = registry.Digest{9}
	_, _, err = stop.successor(retired, final, now)
	require.ErrorIs(t, err, registry.ErrConflict)
}

func TestGuidedIssuerResidualExceptions(t *testing.T) {
	now := time.Now().UTC()
	issuer := bindingIssuer(1)
	scope := decision.Scope{
		Protocol: decision.Native, Provisioner: "p", Population: "all", Generation: issuer.Path.Generation, Signer: issuer.Profile,
		Subject: decision.Profile{Algorithm: issuer.Profile, Usage: x509.KeyUsageDigitalSignature},
	}
	grant := decision.Exception{
		Scope: scope, Operation: decision.Renew, Approved: true, Owner: "admin", Reason: "continuity",
		RiskReference: "risk", ReviewAt: now.Add(time.Hour), EndsAt: now.Add(2 * time.Hour),
	}
	row := decision.Policy{
		Scope: scope, CertificateSigning: decision.ByException, Exception: &grant,
		Global: decision.Rights{Issue: decision.Allow, Renew: decision.Allow},
	}
	require.True(t, row.ValidRow(now, registry.MaxProvisionerBytes))
	rights := decision.Rights{Issue: decision.Deny, Renew: decision.Allow, Rekey: decision.Deny}
	limited, ok := row.RestrictSigning(rights)
	require.True(t, ok)
	require.Equal(t, row.Exception, limited.Exception)
	require.NotSame(t, row.Exception, limited.Exception)
	rights.Issue = decision.Allow
	_, ok = row.RestrictSigning(rights)
	require.False(t, ok)
	rights.Issue, rights.Renew = decision.Deny, decision.Deny
	limited, ok = row.RestrictSigning(rights)
	require.True(t, ok)
	require.Nil(t, limited.Exception)
	require.Equal(t, decision.Forbidden, limited.CertificateSigning)
	row.Exception = nil
	row.Exceptions = []decision.Exception{grant}
	limited, ok = row.RestrictSigning(rights)
	require.True(t, ok)
	require.Empty(t, limited.Exceptions)
	require.Len(t, row.Exceptions, 1)
	rights.Renew = decision.Allow
	row.Population.Renew = decision.Deny
	_, ok = row.RestrictSigning(rights)
	require.False(t, ok)
}
