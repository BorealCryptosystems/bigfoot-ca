// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/stretchr/testify/require"
)

func TestIssuerPolicyDocumentHistory(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	listener := budgetListener(t)
	cfg.InsecureAddress = listener.Addr().String()
	f := activateIssuerListener(t, cfg, "acme/test")
	first, err := f.store.LoadPolicyDocument(f.assignment.Revision.Candidate)
	require.NoError(t, err)
	next := f.switchOrderIssuer(t, "acme/test")
	current, err := f.store.LoadPolicyDocument(next.Revision.Candidate)
	require.NoError(t, err)
	require.NotEqual(t, first, current)
	repeated, err := f.store.LoadPolicyDocument(f.assignment.Revision.Candidate)
	require.NoError(t, err)
	require.Equal(t, first, repeated)
	for _, raw := range [][]byte{first, current} {
		var p authority.IssuerPolicies
		require.NoError(t, json.Unmarshal(raw, &p))
		encoded, err := json.Marshal(p)
		require.NoError(t, err)
		require.Equal(t, raw, encoded)
		require.NotEmpty(t, p.Publication)
	}
}
