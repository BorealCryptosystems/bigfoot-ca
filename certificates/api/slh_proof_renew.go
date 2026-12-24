// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
)

type slhProofV1RenewAuthority interface {
	GetConfig() *config.Config
	RenewSLHWithProofV1(context.Context,
		authority.SLHProofV1RenewRequest) ([]casapi.X509Certificate, error)
	RekeySLHWithProofV1(context.Context,
		authority.SLHProofV1RenewRequest) ([]casapi.X509Certificate, error)
}

// renewSLHProofV1IfSelected dispatches solely by the dedicated media type.
// An SLH issuer requires v1 and cannot fall back to the older x5c transport.
// Classic and ML-DSA issuers without a v1 media type keep their old route.
func renewSLHProofV1IfSelected(w http.ResponseWriter, r *http.Request) bool {
	return cycleSLHProofV1IfSelected(w, r, false)
}

func rekeySLHProofV1IfSelected(w http.ResponseWriter, r *http.Request) bool {
	return cycleSLHProofV1IfSelected(w, r, true)
}

func cycleSLHProofV1IfSelected(w http.ResponseWriter, r *http.Request,
	rekey bool,
) bool {
	a := mustAuthority(r.Context())
	renewer, ok := a.(slhProofV1RenewAuthority)
	if !ok || renewer.GetConfig() == nil || !renewer.GetConfig().SLHProofActive() {
		return false
	}
	configuration := renewer.GetConfig()
	policy := configuration.EffectiveSLHProofPolicy()
	selected, err := selectSLHProofV1MediaType(r, policy.HeaderBytes)
	if err != nil {
		render.Error(w, r, errs.BadRequest("invalid SLH proof content type"))
		return true
	}
	// An SLH issuer can certify a composite subject. Dispatch only the
	// explicitly marked old-key proof to the composite verifier. Never
	// reinterpret a malformed or ambiguous SLH proof as a different one.
	if markers := r.Header.Values("Bigfoot-Proof"); len(markers) > 0 {
		if len(markers) != 1 || markers[0] != "composite-x5c" || selected {
			render.Error(w, r, errs.BadRequest("ambiguous renewal proof"))
			return true
		}
		return false
	}
	if !selected {
		if capability.IsSLH(configuration.AuthorityConfig.X509Profile) {
			render.Error(w, r, errs.BadRequest("SLH cycle requires proof v1 content type"))
			return true
		}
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
	ctx := provisioner.NewContextWithMethod(r.Context(), provisioner.RenewMethod)
	input := authority.SLHProofV1RenewRequest{
		Proof: envelope.proof, PresentedLeafDER: envelope.certificate,
		IntermediatesDER: envelope.intermediates, Request: envelope.request,
	}
	var chain []casapi.X509Certificate
	if rekey {
		chain, err = renewer.RekeySLHWithProofV1(ctx, input)
	} else {
		chain, err = renewer.RenewSLHWithProofV1(ctx, input)
	}
	if err != nil {
		render.Error(w, r, err)
		return true
	}
	writeSLHSignResponse(w, r, a, chain)
	return true
}
