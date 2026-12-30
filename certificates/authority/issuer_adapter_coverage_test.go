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
	"github.com/stretchr/testify/require"
)

func TestIssuerAdapterRevocationCoverage(t *testing.T) {
	scope := decision.Scope{Protocol: decision.Native, Provisioner: "oidc",
		Subject: decision.Profile{Algorithm: decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, Usage: x509.KeyUsageDigitalSignature}}
	adapters := map[string]provisioner.Type{"oidc": provisioner.TypeOIDC}
	for _, tc := range []struct {
		name        string
		self, token bool
		accepted    bool
	}{
		{"token-only", false, true, false},
		{"holder-only", true, false, true},
		{"holder-and-token", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grant := RevocationGrant{Policy: decision.Policy{Scope: scope}, Self: tc.self, Token: tc.token}
			err := checkAdapterRevocation(adapters, []RevocationGrant{grant})
			if tc.accepted {
				require.NoError(t, err)
			} else {
				var loss *registry.RevocationCoverageError
				require.ErrorAs(t, err, &loss)
				require.Equal(t, scope, loss.Losses[0].Scope)
			}
		})
	}
	grant := RevocationGrant{Policy: decision.Policy{Scope: scope}, Token: true}
	require.NoError(t, checkAdapterRevocation(map[string]provisioner.Type{"oidc": provisioner.TypeK8sSA}, []RevocationGrant{grant}))
	grant.Self = true
	grant.Policy.Scope.Subject.Algorithm = decision.Algorithm{Name: "ML-KEM-768"}
	require.Error(t, checkAdapterRevocation(adapters, []RevocationGrant{grant}))

	// Late SDK attachment must reject a previously assembled token-only plan.
	r := &IssuerRuntime{owner: &runtimeOwner{}}
	require.ErrorIs(t, r.bindProvisioners(provisioner.List{(*provisioner.OIDC)(nil)}), registry.ErrInvalid)
	r.owner.current.Store(&issuerSnapshot{publicRevocations: []RevocationGrant{{Policy: decision.Policy{Scope: scope}, Token: true}}})
	list := provisioner.List{&provisioner.OIDC{Type: "OIDC", Name: "oidc", ClientID: "oidc"}}
	require.Error(t, r.bindProvisioners(list))
	require.Nil(t, r.owner.adapters)
	r.owner.current.Store(&issuerSnapshot{publicRevocations: []RevocationGrant{{Policy: decision.Policy{Scope: scope}, Self: true}}})
	require.NoError(t, r.bindProvisioners(list))
	require.NoError(t, r.bindProvisioners(list))
	require.ErrorIs(t, r.bindProvisioners(provisioner.List{}), registry.ErrConflict)
}

func TestIssuerSnapshotExceptionDeadline(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		legacy   bool
		protocol decision.Protocol
		deadline bool
	}{
		{"legacy-native", true, decision.Native, true},
		{"legacy-acme", true, decision.ACME, true},
		{"independent-native", false, decision.Native, false},
		{"independent-acme", false, decision.ACME, false},
		{"publication", false, decision.Publisher, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := new(issuerSnapshot)
			for _, offset := range []time.Duration{2 * time.Hour, time.Hour, 3 * time.Hour} {
				row := decision.Policy{Scope: decision.Scope{Protocol: tc.protocol}}
				e := decision.Exception{Scope: row.Scope, Operation: decision.Issue, ReviewAt: at, EndsAt: at.Add(offset)}
				if tc.legacy {
					row.Exception = &e
				} else {
					row.Exceptions = []decision.Exception{e}
				}
				snap.addReview(row)
			}
			require.Len(t, snap.reviews, 3)
			if tc.deadline {
				require.Equal(t, at.Add(time.Hour), snap.deadline)
			} else {
				require.True(t, snap.deadline.IsZero())
			}
		})
	}
}
