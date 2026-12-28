// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/stretchr/testify/require"
)

func TestX5CCompositeIssuerPolicy(t *testing.T) {
	for _, profile := range composite.Profiles() {
		issuer, err := profile.Name()
		require.NoError(t, err)
		t.Run(issuer, func(t *testing.T) {
			if !profile.Available() {
				require.NotEmpty(t, SignatureSubjectRestriction(&X5C{}, issuer, "ECDSA", IssueX509))
				return
			}
			p := &X5C{SignaturePolicy: &SignaturePolicy{
				AllowedProfiles:   []string{"ECDSA", "ML-DSA-44", "SLH-DSA-SHA2-128f"},
				AllowedOperations: []string{"issue", "renew", "rekey"},
			}}
			for _, op := range []X509Operation{IssueX509, RenewX509, RekeyX509} {
				for _, subject := range p.SignaturePolicy.AllowedProfiles {
					require.Empty(t, SignatureSubjectRestriction(p, issuer, subject, op))
				}
			}
			require.Equal(t, "signature_profile_denied", SignatureSubjectRestriction(p, issuer, "Ed25519", IssueX509))
			require.Error(t, ValidateAdapterSettings(p, issuer, false), "SLH proof must be enabled")
			require.NoError(t, ValidateAdapterSettings(p, issuer, true))
			p.SignaturePolicy.AllowedProfiles = []string{issuer}
			require.Equal(t, "unsupported_subject_proof", SignatureSubjectRestriction(p, issuer, issuer, IssueX509))
			p.SignaturePolicy = nil
			require.Equal(t, "signature_profile_denied", SignatureSubjectRestriction(p, issuer, "ECDSA", IssueX509))
			require.NotEmpty(t, AdapterRestriction((*X5C)(nil), issuer, IssueX509))
			for _, foreign := range []Interface{&OIDC{}, &K8sSA{}, &SCEP{}} {
				require.NotEmpty(t, AdapterRestriction(foreign, issuer, IssueX509))
			}
		})
	}
}
