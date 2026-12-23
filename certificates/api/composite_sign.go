package api

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type compositeSigningAuthority interface {
	CompositeX509Profile() (string, bool)
	MaxCompositeRequestBytes() int64
	SignCompositeWithContext(
		ctx context.Context,
		request casapi.X509Request,
		opts provisioner.SignOptions,
		signOpts ...provisioner.SignOption,
	) ([]casapi.X509Certificate, error)
}

func signCompositeIfSelected(w http.ResponseWriter, r *http.Request) bool {
	a := mustAuthority(r.Context())
	signer, ok := a.(compositeSigningAuthority)
	if !ok {
		return false
	}
	name, selected := signer.CompositeX509Profile()
	if !selected {
		return false
	}
	profile, err := composite.ProfileFromName(name)
	if err != nil {
		render.Error(w, r, errs.BadRequest("invalid composite X.509 profile"))
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, signer.MaxCompositeRequestBytes())
	var body SignRequest
	if err := readSignRequest(r.Body, &body, &body.CsrPEM); err != nil {
		render.Error(w, r, errs.BadRequestErr(err, "error reading composite sign request"))
		return true
	}
	if body.CsrPEM.CertificateRequest == nil || body.OTT == "" {
		render.Error(w, r, errs.BadRequest("missing composite csr or ott"))
		return true
	}
	request, err := parseCompositeSignCSR(body.CsrPEM.Raw, profile)
	if err != nil {
		render.Error(w, r, errs.BadRequest("invalid composite csr"))
		return true
	}
	logOtt(w, body.OTT)
	ctx := provisioner.NewContextWithMethod(r.Context(), provisioner.SignMethod)
	signOptions, err := a.Authorize(ctx, body.OTT)
	if err != nil {
		render.Error(w, r, errs.UnauthorizedErr(err))
		return true
	}
	chain, err := signer.SignCompositeWithContext(ctx, request, provisioner.SignOptions{
		NotBefore:    body.NotBefore,
		NotAfter:     body.NotAfter,
		TemplateData: body.TemplateData,
	}, signOptions...)
	if err != nil {
		render.Error(w, r, errs.ForbiddenErr(err, "error signing composite certificate"))
		return true
	}
	writeCompositeSignResponse(w, r, a, chain)
	return true
}

func readCompositeJSON(body io.Reader, value any) error {
	decoder := json.NewDecoder(body)
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("additional composite JSON value")
		}
		return err
	}
	return nil
}

func writeCompositeSignResponse(w http.ResponseWriter, r *http.Request, a Authority, chain []casapi.X509Certificate) {
	if len(chain) == 0 {
		render.Error(w, r, errs.InternalServer("composite CA response is empty"))
		return
	}
	projections := make([]*x509.Certificate, 0, len(chain))
	for _, item := range chain {
		certificate, err := x509.ParseCertificate(item.RawDER())
		if err != nil {
			render.Error(w, r, errs.InternalServerErr(err))
			return
		}
		projections = append(projections, certificate)
	}
	issued, err := chain[0].Composite()
	if err != nil {
		render.Error(w, r, errs.InternalServerErr(err))
		return
	}
	projections[0].PublicKey = issued.SubjectPublicKey()
	encoded := certChainToPEM(projections)
	var issuer Certificate
	if len(encoded) > 1 {
		issuer = encoded[1]
	}
	LogCertificate(w, projections[0])
	render.JSONStatus(w, r, &SignResponse{
		ServerPEM:    encoded[0],
		CaPEM:        issuer,
		CertChainPEM: encoded,
		TLSOptions:   a.GetTLSOptions(),
	}, http.StatusCreated)
}

func parseCompositeSignCSR(der []byte, profile composite.Profile) (casapi.X509Request, error) {
	if !profile.Available() {
		return casapi.X509Request{}, composite.ErrProfile
	}
	return casapi.ParseCompositeSubjectRequest(der, composite.DERLimits{
		MaxBytes:    composite.MaxTransportChainDERBytes,
		MaxDepth:    32,
		MaxElements: 10000,
	})
}
