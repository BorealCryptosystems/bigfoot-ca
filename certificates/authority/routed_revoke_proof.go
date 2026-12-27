// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"errors"
	"math/big"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
	"github.com/google/uuid"
)

type routedProofRevocation struct {
	IssuanceID *string `json:"issuanceId,omitempty"`
	Serial     *string `json:"serial,omitempty"`
	ReasonCode int     `json:"reasonCode"`
	Reason     string  `json:"reason"`
	Passive    bool    `json:"passive"`
}

// RevokeRoutedSLH authenticates a native holder from its signed thumbprint,
// historical chain and exact operation bytes. The proof grants only access to
// that holder's recorded leaf, subject to the historical Self policy. It does
// not grant provisioner-wide revocation. Inputs remain owned by the caller.
// Recorded may be true even on publication failure; never replay that effect.
func (a *Authority) RevokeRoutedSLH(ctx context.Context, in SLHProofV1RenewRequest) (RevocationResult, error) {
	var out RevocationResult
	if a == nil || a.config == nil || !a.UsesIssuerRuntime() || ctx == nil {
		return out, ErrRevocationCredential
	}
	if len(in.Request) == 0 || int64(len(in.Request)) > a.config.EffectiveSLHProofPolicy().ApplicationBytes {
		return out, registry.ErrInvalid
	}
	var request routedProofRevocation
	if rajson.Decode(in.Request, &request) != nil || !request.Passive {
		return out, registry.ErrInvalid
	}
	var id uuid.UUID
	if request.IssuanceID != nil {
		var err error
		id, err = uuid.Parse(*request.IssuanceID)
		if err != nil || id == uuid.Nil || id.String() != *request.IssuanceID {
			return out, registry.ErrInvalid
		}
	}
	serialText := ""
	if request.Serial != nil {
		serialText = *request.Serial
		if len(serialText) == 0 || len(serialText) > 48 {
			return out, registry.ErrInvalid
		}
		serial, ok := new(big.Int).SetString(serialText, 10)
		if !ok || serial.Sign() <= 0 || serial.BitLen() > 159 || serial.String() != serialText {
			return out, registry.ErrInvalid
		}
	}
	if id == uuid.Nil && request.Serial == nil {
		return out, registry.ErrInvalid
	}
	holder, consume, err := a.verifyRoutedSLHHolder(ctx, in, "revoke")
	if err != nil {
		return out, errors.Join(ErrRevocationCredential, err)
	}
	options := &RevokeOptions{
		Serial: serialText, Reason: request.Reason, ReasonCode: request.ReasonCode, PassiveOnly: true,
	}
	return a.revokeScoped(ctx, id, options, holder.Raw, consume)
}
