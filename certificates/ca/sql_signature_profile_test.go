// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql/database"
	"github.com/stretchr/testify/require"
)

func TestSharedSignatureProfilePublication(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	transitionSigner(t, cfg)
	a := cfg.AuthorityConfig
	login := a.Provisioners[len(a.Provisioners)-1].(*provisioner.JWK)
	a.Provisioners = provisioner.List{login}
	login.ID = ""
	empty := new(database.Tx)
	require.NoError(t, appendSharedSignatureProfiles(empty, cfg))
	require.Empty(t, empty.Operations)
	a.EnableAdmin = true
	a.ExclusiveSQLAdmin = true
	require.NoError(t, appendSharedSignatureProfiles(empty, cfg))
	require.Empty(t, empty.Operations)
	a.ExclusiveSQLAdmin = false
	policy := login.SignaturePolicy
	login.SignaturePolicy = nil
	require.NoError(t, appendSharedSignatureProfiles(empty, cfg))
	require.Empty(t, empty.Operations)
	login.SignaturePolicy = policy
	login.SignaturePolicy.AllowedECDSACurves = []string{"unsupported"}
	require.Error(t, appendSharedSignatureProfiles(empty, cfg))
	require.Empty(t, empty.Operations)
	login.SignaturePolicy.AllowedECDSACurves = []string{"P-256"}
	ac := &provisioner.ACME{Type: "ACME", Name: "acme", SignaturePolicy: policy, RequireEAB: true}
	a.Provisioners = append(a.Provisioners, ac)
	require.Error(t, appendSharedSignatureProfiles(empty, cfg))
	require.Empty(t, empty.Operations)
	ac.RequireEAB = false
	cfg.Issuers = []byte("[]")
	require.ErrorContains(t, appendSharedSignatureProfiles(empty, cfg), "standalone initialization")
	cfg.Issuers = nil
	a.DeploymentType = "linked"
	require.ErrorContains(t, appendSharedSignatureProfiles(empty, cfg), "standalone initialization")
	a.DeploymentType = ""
	a.Admins = []*linkedca.Admin{{Subject: "existing"}}
	require.ErrorContains(t, appendSharedSignatureProfiles(empty, cfg), "standalone initialization")
	a.Admins = nil
	require.Empty(t, empty.Operations)
	require.NoError(t, appendSharedSignatureProfiles(empty, cfg))
	require.Len(t, empty.Operations, 2*(len(a.Provisioners)+1))
	for i := 0; i < len(empty.Operations); i += 2 {
		check, write := empty.Operations[i], empty.Operations[i+1]
		require.Equal(t, database.CmpOrRollback, check.Cmd)
		require.Nil(t, check.CmpValue)
		require.Equal(t, database.Set, write.Cmd)
		require.NotEmpty(t, write.Value)
		require.Equal(t, check.Key, write.Key)
		require.Equal(t, check.Bucket, write.Bucket)
	}
	require.Empty(t, login.PolicyRevision)
	require.Empty(t, ac.KEMRevision)
}
