// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/stretchr/testify/require"
)

func TestPoPDecisionOrderBinding(t *testing.T) {
	assignment := orderAssignment()
	order := &dbOrder{ID: "order", AccountID: "account", ProvisionerID: "provisioner", Assignment: &assignment, InitialPolicyJSON: orderPolicyFixture(t)}
	binding := authority.ACMEOrderBinding{Assignment: assignment, OrderID: order.ID, AccountID: order.AccountID,
		ProvisionerID: order.ProvisionerID, InitialPolicyDigest: sha256.Sum256(order.InitialPolicyJSON)}
	digest, err := binding.RequestDigest([32]byte{})
	require.NoError(t, err)
	d := testPoPDecision()
	require.False(t, poPDecisionMatchesOrder(d, order))
	d.OrderBinding = hex.EncodeToString(digest[:])
	d.AttributionHash = strings.Repeat("a", 64)
	d.AttributionName = "original-provisioner"
	require.True(t, d.Valid())
	require.True(t, poPDecisionMatchesOrder(d, order))
	for _, what := range []string{"account", "provisioner", "order", "policy", "path", "unbound"} {
		t.Run(what, func(t *testing.T) {
			other := *order
			switch what {
			case "account":
				other.AccountID += "x"
			case "provisioner":
				other.ProvisionerID += "x"
			case "order":
				other.ID += "x"
			case "policy":
				other.InitialPolicyJSON = append([]byte(" "), other.InitialPolicyJSON...)
			case "path":
				a := assignment
				a.Path.Chain[0] ^= 1
				other.Assignment = &a
			case "unbound":
				other.Assignment = nil
			}
			require.False(t, poPDecisionMatchesOrder(d, &other))
		})
	}
	for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("a", 65), strings.Repeat("a", 1<<20)} {
		changed := d
		changed.OrderBinding = bad
		require.False(t, changed.Valid())
		changed = d
		changed.AttributionHash = bad
		require.False(t, changed.Valid())
	}
}

func TestPoPResultObservationEncoding(t *testing.T) {
	now := time.Now().UTC()
	trace := popTrace{
		Request:       testPoPRequest(),
		Decision:      testPoPDecision(),
		Version:       3,
		Phase:         popTraceSigned,
		OrderID:       "order",
		AccountID:     "account",
		ProvisionerID: "provisioner",
		FinalizerID:   "owner",
		Serial:        "1",
		DERHash:       sha256.Sum256([]byte("signed chain")),
		Engaged:       true,
		UpdatedAt:     now,
	}
	check := func(want bool) {
		t.Helper()
		raw, err := json.Marshal(trace)
		require.NoError(t, err)
		_, err = decodePoPTrace(trace.OrderID, raw)
		if want {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
	}
	check(true)
	trace.ResultObservedAt = now
	check(false)
	trace.Decision.OrderBinding = strings.Repeat("a", 64)
	trace.Decision.AttributionHash = strings.Repeat("b", 64)
	trace.Decision.AttributionName = "original-provisioner"
	check(true)
	trace.ResultObservedAt = time.Time{}
	check(false)
	trace.ResultObservedAt = now
	trace.Phase = popTraceEngaged
	trace.Serial = ""
	trace.DERHash = [32]byte{}
	check(false)
}
