package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	_, selected := signer.CompositeX509Profile()
	limit := signer.MaxCompositeRequestBytes()
	if limit <= 0 {
		render.Error(w, r, errs.BadRequest("invalid composite request limit"))
		return true
	}
	var body SignRequest
	var encoded string
	var input io.Reader = http.MaxBytesReader(w, r.Body, limit)
	if !selected {
		// Preserve the body for the native and SLH handlers, including their own limits.
		original := r.Body
		prefix, err := io.ReadAll(io.LimitReader(original, limit+1))
		if err != nil {
			render.Error(w, r, errs.BadRequest("cannot read sign request"))
			return true
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(prefix), original), original}
		if int64(len(prefix)) > limit {
			return false
		}
		input = bytes.NewReader(prefix)
	}
	if err := readSignRequest(input, &body, &encoded); err != nil {
		if !selected {
			return false
		}
		render.Error(w, r, errs.BadRequest("invalid signing request"))
		return true
	}
	block, rest := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(bytes.TrimSpace([]byte(encoded)), []byte("-----BEGIN CERTIFICATE REQUEST-----")) {
		if !selected {
			return false
		}
		render.Error(w, r, errs.BadRequest("invalid csr PEM"))
		return true
	}
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	var request casapi.X509Request
	var err error
	if selected {
		request, err = casapi.ParseSignatureRequest(block.Bytes, limits)
	} else {
		if !casapi.HasCompositeRequestKey(block.Bytes) {
			return false
		}
		request, err = casapi.ParseCompositeSubjectRequest(block.Bytes, limits)
	}
	if err != nil || body.OTT == "" {
		render.Error(w, r, errs.BadRequest("invalid csr or missing ott"))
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
	if issued, err := chain[0].Composite(); err == nil {
		projections[0].PublicKey = issued.SubjectPublicKey()
	} else if mixed, err := chain[0].Mixed(); err == nil {
		projections[0] = mixed
	} else {
		render.Error(w, r, errs.InternalServer("invalid signed result"))
		return
	}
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
