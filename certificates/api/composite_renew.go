package api

import (
	"context"
	"io"
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type compositeRenewAuthority interface {
	CompositeX509Profile() (string, bool)
	MaxCompositeRequestBytes() int64
	MaxCompositeLifecycleBytes() int64
	RenewCompositeWithToken(context.Context, string, *casapi.X509Request) ([]casapi.X509Certificate, error)
}

type compositeLifecycleRequest struct {
	Token  string             `json:"token,omitempty"`
	CsrPEM CertificateRequest `json:"csr,omitempty"`
}

func renewCompositeIfSelected(w http.ResponseWriter, r *http.Request, rekey bool) bool {
	a := mustAuthority(r.Context())
	renewer, ok := a.(compositeRenewAuthority)
	if !ok {
		return false
	}
	name, selected := renewer.CompositeX509Profile()
	if !selected {
		return false
	}
	header := r.Header.Get(authorizationHeader)
	if header != "" && (!strings.HasPrefix(header, bearerScheme+" ") ||
		len(header) == len(bearerScheme)+1) {
		render.Error(w, r, errs.BadRequest("invalid composite renewal authorization"))
		return true
	}
	limit := renewer.MaxCompositeLifecycleBytes()
	if header != "" {
		limit = renewer.MaxCompositeRequestBytes()
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	var body compositeLifecycleRequest
	if err := readCompositeJSON(r.Body, &body); err != nil &&
		!(err == io.EOF && header != "" && !rekey) {
		render.Error(w, r, errs.BadRequest("invalid composite lifecycle request"))
		return true
	}
	if (header == "") == (body.Token == "") {
		render.Error(w, r, errs.BadRequest("exactly one composite renewal token is required"))
		return true
	}
	token := body.Token
	if header != "" {
		token = strings.TrimPrefix(header, bearerScheme+" ")
	}
	var replacement *casapi.X509Request
	if rekey {
		profile, err := composite.ProfileFromName(name)
		if err != nil {
			render.Error(w, r, errs.BadRequest("invalid composite X.509 profile"))
			return true
		}
		if body.CsrPEM.CertificateRequest == nil {
			render.Error(w, r, errs.BadRequest("invalid composite rekey request"))
			return true
		}
		parsed, err := parseCompositeSignCSR(body.CsrPEM.Raw, profile)
		if err != nil {
			render.Error(w, r, errs.BadRequest("invalid composite replacement CSR"))
			return true
		}
		replacement = &parsed
	}
	ctx := provisioner.NewContextWithMethod(r.Context(), provisioner.RenewMethod)
	chain, err := renewer.RenewCompositeWithToken(ctx, token, replacement)
	if err != nil {
		render.Error(w, r, err)
		return true
	}
	logOtt(w, token)
	writeCompositeSignResponse(w, r, a, chain)
	return true
}
