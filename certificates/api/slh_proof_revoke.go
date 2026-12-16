// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

type slhProofV1RevokeAuthority interface {
	GetConfig() *config.Config
	RevokeWithSLHProofV1(context.Context,
		authority.SLHProofV1RenewRequest) (*authority.RevokeOptions, error)
}

func revokeSLHProofV1IfSelected(w http.ResponseWriter, r *http.Request) bool {
	a := mustAuthority(r.Context())
	revoker, ok := a.(slhProofV1RevokeAuthority)
	if !ok || revoker.GetConfig() == nil || !revoker.GetConfig().SLHProofActive() {
		return false
	}
	policy := revoker.GetConfig().EffectiveSLHProofPolicy()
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
	options, err := revoker.RevokeWithSLHProofV1(r.Context(),
		authority.SLHProofV1RenewRequest{
			Proof: envelope.proof, PresentedLeafDER: envelope.certificate,
			IntermediatesDER: envelope.intermediates, Request: envelope.request,
		})
	if err != nil {
		render.Error(w, r, err)
		return true
	}
	logRevoke(w, options)
	render.JSON(w, r, &RevokeResponse{Status: "ok"})
	return true
}
