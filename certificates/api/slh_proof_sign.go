// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"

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
	chain, err := signer.SignWithSLHProofV1(r.Context(),
		authority.SLHProofV1RenewRequest{
			Proof: envelope.proof, PresentedLeafDER: envelope.certificate,
			IntermediatesDER: envelope.intermediates, Request: envelope.request,
		})
	if err != nil {
		render.Error(w, r, err)
		return true
	}
	writeSLHSignResponse(w, r, a, chain)
	return true
}
