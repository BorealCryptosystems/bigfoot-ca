// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package apiv1

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"unicode/utf8"
)

// KEMIssuanceDecision identifies the immutable authorized effect before the
// durable ACME reservation. It contains only public values and hashes.
type KEMIssuanceDecision struct {
	// AttributionName preserves the public ACME provisioner name at dispatch.
	// ID comes from the immutable order binding and type is always ACME.
	// Together they must reproduce AttributionHash before result storage.
	AttributionName   string   `json:"attributionName,omitempty"`
	AttributionHash   string   `json:"attributionHash,omitempty"`
	OrderBinding      string   `json:"orderBinding,omitempty"`
	AdminAuthorityID  string   `json:"adminAuthorityID,omitempty"`
	AdminRevision     string   `json:"adminRevision,omitempty"`
	Serial            string   `json:"serial"`
	IssuerFingerprint [32]byte `json:"issuerFingerprint"`
	DecisionHash      [32]byte `json:"decisionHash"`
}

type kemDecisionKey struct{}

// Valid checks for a positive canonical RFC 5280 serial and complete binding.
func (d KEMIssuanceDecision) Valid() bool {
	if (d.OrderBinding == "") != (d.AttributionHash == "") ||
		(d.OrderBinding == "") != (d.AttributionName == "") {
		return false
	}
	if !utf8.ValidString(d.AttributionName) || len(d.AttributionName) > 4<<10 {
		return false
	}
	name, err := json.Marshal(d.AttributionName)
	if err != nil || len(name) > 4<<10 {
		return false
	}
	for _, field := range []string{d.OrderBinding, d.AttributionHash} {
		if field == "" {
			continue
		}
		if len(field) != 64 {
			return false
		}
		raw, err := hex.DecodeString(field)
		if err != nil || len(raw) != 32 || strings.ToLower(field) != field {
			return false
		}
	}
	if (d.AdminAuthorityID == "") != (d.AdminRevision == "") || len(d.AdminAuthorityID) > 128 || len(d.AdminRevision) > 128 {
		return false
	}
	if len(d.Serial) == 0 || len(d.Serial) > 48 || d.IssuerFingerprint == [32]byte{} || d.DecisionHash == [32]byte{} {
		return false
	}
	n, ok := new(big.Int).SetString(d.Serial, 10)
	return ok && n.Sign() > 0 && n.BitLen() <= 159 && n.String() == d.Serial
}

// WithKEMIssuanceDecision copies the decision into the reservation context.
func WithKEMIssuanceDecision(ctx context.Context, d KEMIssuanceDecision) context.Context {
	return context.WithValue(ctx, kemDecisionKey{}, d)
}

// KEMIssuanceDecisionFromContext rejects incomplete or absent decisions.
func KEMIssuanceDecisionFromContext(ctx context.Context) (KEMIssuanceDecision, bool) {
	if ctx == nil {
		return KEMIssuanceDecision{}, false
	}
	d, ok := ctx.Value(kemDecisionKey{}).(KEMIssuanceDecision)
	return d, ok && d.Valid()
}
