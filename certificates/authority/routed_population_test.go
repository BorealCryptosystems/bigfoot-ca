// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// Exercise the claim decoder downstream of signature verification. The live
// client tests cover the actual authenticated token, CSR and HTTP envelope.
func TestPopulationClaimsBinding(t *testing.T) {
	p := &provisioner.JWK{ID: "test", Name: "test"}
	csr := []byte("bound")
	h := sha256.Sum256(csr)
	cnf := `,"cnf":{"x5rt#S256":"` + base64.RawURLEncoding.EncodeToString(h[:]) + `"}`
	token := func(claims string) string {
		payload := `{"iss":"test","sub":"test","jti":"test"` + claims + `}`
		return "header." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".signature"
	}
	a, b := `,"population":"A"`, `,"population":"B"`
	selection := func(claims string, group []string) (registry.Selection, error) {
		r, _, err := nativeSelection(p, token(claims), nil, group, csr, provisioner.SignOptions{})
		return r, err
	}
	one, err := selection(a+cnf, []string{"A"})
	require.NoError(t, err)
	two, err := selection(b+cnf, []string{"B"})
	require.NoError(t, err)
	require.Equal(t, one.Intent, two.Intent)
	require.NotEqual(t, one.RequestHash, two.RequestHash)
	for _, bad := range []string{
		a, cnf, b + cnf, a + a + cnf, a + cnf + cnf, a + `,"Population":"A"` + cnf,
		a + `,"popul\u0061tion":"A"` + cnf, a + `,"cnf":{"x5rt#S256":"wrong"}`,
		`,"population":null` + cnf, `,"population":[]` + cnf,
	} {
		_, err := selection(bad, []string{"A"})
		require.Error(t, err, bad)
	}
	for _, group := range [][]string{nil, {}, {"A", "A"}, {"a"}} {
		_, err := selection(a+cnf, group)
		require.Error(t, err)
	}
	require.Error(t, validateFixedX5CClaims(token(a+cnf)))
	require.Error(t, validateFixedX5CClaims(token(`,"population":null`)))
}

func TestPopulationRefusalProjection(t *testing.T) {
	d := decision.PopulationDecision{
		Group: "private-group", WindowID: "private-window", At: time.Unix(100, 0),
		NextChange: time.Unix(200, 0), Subject: decision.Algorithm{Name: "ECDSA", Curve: "P-256"},
		RekeyProfiles: []decision.Algorithm{{Name: "ML-DSA-65"}},
	}
	fallback := errors.New("unavailable")
	for _, code := range []string{"GROUP_UNKNOWN", "GROUP_DENIED", "REKEY_REQUIRED"} {
		err := routedRefusal(&registry.PopulationError{Code: code, Decision: d}, fallback)
		b, e := json.Marshal(err)
		require.NoError(t, e)
		require.NotContains(t, string(b), "private-")
		var decoded errs.Error
		require.NoError(t, json.Unmarshal(b, &decoded))
		require.Equal(t, 403, decoded.Status)
		if code == "REKEY_REQUIRED" {
			require.Equal(t, code, decoded.Code)
			require.Contains(t, decoded.Error(), "P-256")
			require.Contains(t, decoded.Error(), "ML-DSA-65")
			require.Contains(t, decoded.Error(), d.NextChange.UTC().Format(time.RFC3339))
		} else {
			require.Equal(t, "GROUP_UNKNOWN", decoded.Code)
			require.NotContains(t, string(b), "1970")
			require.NotContains(t, string(b), "P-256")
		}
	}
	require.Same(t, fallback, routedRefusal(registry.ErrStore, fallback))
}

func TestPopulationInventoryRights(t *testing.T) {
	for _, action := range []string{"crypto.inventory", "crypto.impact", "crypto.summary"} {
		for _, read := range []bool{false, true} {
			for _, simulate := range []bool{false, true} {
				g := IssuerAdminGrant{ReadPopulations: read, SimulatePopulations: simulate}
				require.Equal(t, read && simulate, populationRights(g, PopulationRequest{Action: action}), action)
			}
		}
	}
}
