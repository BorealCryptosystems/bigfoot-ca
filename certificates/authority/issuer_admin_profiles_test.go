// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestACMEProfilePreview(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policy     *provisioner.SignaturePolicy
		state      decision.IssuerState
		permission decision.Permission
		bound      bool
		want       int
		exception  string
	}{
		{"implicit-mixed", nil, decision.Active, decision.Allow, true, 1, ""},
		{"explicit-mixed", &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA", "ML-DSA-65"}}, decision.Active, decision.Allow, true, 0, ""},
		{"explicit-exclusion", &provisioner.SignaturePolicy{AllowedProfiles: []string{"ML-DSA-65"}}, decision.Active, decision.Allow, true, 1, ""},
		{"denied-row", nil, decision.Active, decision.Deny, true, 0, ""},
		{"historical-generation", nil, decision.RevocationOnly, decision.Allow, true, 0, ""},
		{"historical-binding", nil, decision.Active, decision.Allow, false, 0, ""},
		{"permitted-exception", nil, decision.Active, decision.Allow, true, 1, "valid"},
		{"expired-exception", nil, decision.Active, decision.Allow, true, 0, "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &provisioner.ACME{Name: "orders", Type: "ACME", SignaturePolicy: tc.policy}
			generation := uuid.New()
			scope := decision.Scope{
				Protocol: decision.ACME, Provisioner: p.GetID(), Population: "all", Generation: generation,
				Signer:  decision.Algorithm{Name: "ML-DSA-65"},
				Subject: decision.Profile{Algorithm: decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, Usage: x509.KeyUsageDigitalSignature},
			}
			view := RevisionView{
				Issuers:  []PublicIssuer{{Generation: generation, State: tc.state}},
				Policies: []decision.Policy{{Scope: scope, Global: decision.Rights{Issue: tc.permission}, CertificateSigning: decision.Permitted}},
			}
			if tc.bound {
				view.Bindings = []registry.IssuerBinding{{Protocol: registry.ACME, Provisioner: p.GetID(), Fixed: generation}}
			}
			row := view.Policies[0]
			if tc.exception != "" {
				now := time.Now().UTC()
				row.CertificateSigning = decision.ByException
				row.Exception = &decision.Exception{
					Scope: scope, Operation: decision.Issue, Approved: true,
					Owner: "operator", Reason: "migration", RiskReference: "review",
					ReviewAt: now.Add(time.Hour), EndsAt: now.Add(time.Hour),
				}
				if tc.exception == "expired" {
					row.Exception.EndsAt = now.Add(-time.Hour)
				}
				view.Policies[0] = visiblePolicy(row)
				require.Empty(t, view.Policies[0].Exception.Owner)
			}
			before, err := json.Marshal(p)
			require.NoError(t, err)
			warnings := acmeProfileWarnings(p, &view, map[decision.Scope]decision.Policy{scope: row})
			require.Len(t, warnings, tc.want)
			after, err := json.Marshal(p)
			require.NoError(t, err)
			require.Equal(t, before, after)
			if tc.want != 0 {
				require.Equal(t, scope, warnings[0].Scope)
				require.Equal(t, "signature_profile_denied", warnings[0].Reason)
			}
		})
	}
}
