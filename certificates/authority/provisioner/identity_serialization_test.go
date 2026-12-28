// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/stretchr/testify/require"
)

func TestProvisionerIdentityRoundTrip(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	const id = "stored-provisioner"
	providers := List{
		&JWK{ID: id, Type: "JWK", Name: "signing", Key: &jose.JSONWebKey{Key: public, KeyID: "credential"}},
		&OIDC{ID: id, Type: "OIDC", Name: "login", ClientID: "audience"},
		&GCP{ID: id, Type: "GCP", Name: "gcp"},
		&AWS{ID: id, Type: "AWS", Name: "aws"},
		&Azure{ID: id, Type: "Azure", Name: "azure"},
		&ACME{ID: id, Type: "ACME", Name: "orders"},
		&X5C{ID: id, Type: "X5C", Name: "holders"},
		&K8sSA{ID: id, Type: "K8sSA", Name: "cluster"},
		&SSHPOP{ID: id, Type: "SSHPOP", Name: "ssh"},
		&SCEP{ID: id, Type: "SCEP", Name: "scep"},
		&Nebula{ID: id, Type: "Nebula", Name: "nebula"},
	}
	for _, provider := range providers {
		t.Run(provider.GetName(), func(t *testing.T) {
			raw, err := json.Marshal(List{provider})
			require.NoError(t, err)
			var wire []map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(raw, &wire))
			var recorded string
			require.NoError(t, json.Unmarshal(wire[0]["id"], &recorded))
			require.Equal(t, id, recorded)
			var decoded List
			require.NoError(t, json.Unmarshal(raw, &decoded))
			require.Len(t, decoded, 1)
			require.Equal(t, id, decoded[0].GetID())
			require.Equal(t, provider.GetIDForToken(), decoded[0].GetIDForToken(), "storage identity must not replace credential lookup")
		})
	}
	withoutID, err := json.Marshal(&ACME{Type: "ACME", Name: "local"})
	require.NoError(t, err)
	var wire map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(withoutID, &wire))
	require.NotContains(t, wire, "id")
}

func TestProvisionerIdentityJSONRefusals(t *testing.T) {
	for _, fields := range []string{
		`"id":"a","id":"b"`, `"ID":"a"`, `"id":null`, `"id":""`,
		`"id":7`, `"id":" a"`, `"id":"a\n"`, `"id":"a\u0000b"`,
		`"id":"` + strings.Repeat("a", maxExplicitProvisionerIDBytes+1) + `"`,
	} {
		t.Run(fields, func(t *testing.T) {
			var decoded List
			require.Error(t, json.Unmarshal([]byte(`[{"type":"ACME","name":"orders",`+fields+`}]`), &decoded))
		})
	}
	var duplicate List
	require.NoError(t, json.Unmarshal([]byte(`[{"type":"ACME","name":"a","id":"same"},{"type":"ACME","name":"b","id":"same"}]`), &duplicate))
	require.Error(t, duplicate.ValidateIdentities())
}
