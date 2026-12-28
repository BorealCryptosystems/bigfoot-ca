// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

type slhProofV1SignAuthority interface {
	GetConfig() *config.Config
	SignWithSLHProofV1(context.Context,
		authority.SLHProofV1RenewRequest) ([]casapi.X509Certificate, error)
}

// A managed issuer retains its durable reference through the protocol adapter.
// The original authority interface remains usable for unmanaged embedders.
type slhProofV1SignResultAuthority interface {
	SignWithSLHProofV1Result(context.Context,
		authority.SLHProofV1RenewRequest) ([]casapi.X509Certificate, uuid.UUID, error)
}

func signSLHProofV1IfSelected(w http.ResponseWriter, r *http.Request) bool {
	a := mustAuthority(r.Context())
	signer, ok := a.(slhProofV1SignAuthority)
	if !ok || signer.GetConfig() == nil || !signer.GetConfig().SLHProofActive() {
		return false
	}
	policy := signer.GetConfig().EffectiveSLHProofPolicy()
	selected, err := selectSLHProofV1MediaType(r, policy.HeaderBytes)
	if err != nil {
		render.Error(w, r, errs.BadRequest("invalid SLH proof content type"))
		return true
	}
	if !selected {
		return false
	}
	if len(r.Header.Values("Authorization")) != 0 {
		render.Error(w, r, errs.BadRequest("SLH proof must be in the request body"))
		return true
	}
	envelope, err := readSLHProofV1Envelope(r,
		slhProofV1LimitsFromPolicy(policy))
	if err != nil {
		render.Error(w, r, errs.BadRequest("invalid SLH proof envelope"))
		return true
	}
	input := authority.SLHProofV1RenewRequest{
		Proof:            envelope.proof,
		PresentedLeafDER: envelope.certificate,
		IntermediatesDER: envelope.intermediates,
		Request:          envelope.request,
	}
	var chain []casapi.X509Certificate
	var id uuid.UUID
	if withResult, ok := signer.(slhProofV1SignResultAuthority); ok {
		chain, id, err = withResult.SignWithSLHProofV1Result(r.Context(), input)
	} else {
		chain, err = signer.SignWithSLHProofV1(r.Context(), input)
	}
	if err != nil {
		writeRoutedError(w, r, id, err)
		return true
	}
	writeSLHSignResponseWithReference(w, r, a, chain, id)
	return true
}
