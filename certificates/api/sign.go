package api

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

// SignRequest is the request body for a certificate signature request.
type SignRequest struct {
	// IssuerGeneration selects an online managed issuer. Omit it to use the
	// server's assignment; a present value must match the JWK token's signed
	// issuerGeneration claim and its confirmation of the exact CSR DER.
	// The server enforces selection rights. Fixed and local authorities refuse
	// this field, including an explicitly empty value.
	IssuerGeneration *string `json:"issuerGeneration,omitempty"`
	// Population selects a pre-existing certificate group within this CA.
	// Omission asks for the authorized default. A selection requires an
	// online JWK proof binding this exact name and the original CSR.
	Population   *string            `json:"population,omitempty"`
	CsrPEM       CertificateRequest `json:"csr"`
	OTT          string             `json:"ott"`
	NotAfter     TimeDuration       `json:"notAfter"`
	NotBefore    TimeDuration       `json:"notBefore"`
	TemplateData json.RawMessage    `json:"templateData,omitempty"`
}

// Validate checks the fields of the SignRequest and returns nil if they are ok
// or an error if something is wrong.
func (s *SignRequest) Validate() error {
	if s.CsrPEM.CertificateRequest == nil {
		return errs.BadRequest("missing csr")
	}
	if err := s.CsrPEM.CertificateRequest.CheckSignature(); err != nil {
		return errs.BadRequestErr(err, "invalid csr")
	}
	if s.OTT == "" {
		return errs.BadRequest("missing ott")
	}

	return nil
}

// SignResponse is the response object of the certificate signature request.
type SignResponse struct {
	IssuanceID   string               `json:"issuanceId,omitempty"`
	ServerPEM    Certificate          `json:"crt"`
	CaPEM        Certificate          `json:"ca"`
	CertChainPEM []Certificate        `json:"certChain"`
	TLSOptions   *config.TLSOptions   `json:"tlsOptions,omitempty"`
	TLS          *tls.ConnectionState `json:"-"`
}

// readSignRequest accepts only the signing envelope. Ignoring an enrollment
// selector could consume an OTT and sign the supplied fallback CSR instead.
// The SLH path needs the PEM string before choosing its CSR parser.
func readSignRequest(r io.Reader, dst *SignRequest, csr any) error {
	return readSignEnvelope(r, dst, csr, nil, nil)
}

func readSignEnvelope(r io.Reader, dst *SignRequest, csr any, selector, population *json.RawMessage) error {
	fields := map[string]any{
		"csr":          csr,
		"ott":          &dst.OTT,
		"notBefore":    &dst.NotBefore,
		"notAfter":     &dst.NotAfter,
		"templateData": &dst.TemplateData,
	}
	if selector != nil {
		fields["issuerGeneration"] = selector
	}
	if population != nil {
		fields["population"] = population
	}
	return readExactFields(r, fields)
}

func readExactFields(r io.Reader, fields map[string]any) error {
	decoder := json.NewDecoder(r)
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return errs.BadRequest("expected a sign request object")
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		target := fields[name]
		if err != nil || !ok || target == nil {
			return errs.BadRequest("unknown or duplicate sign request field")
		}
		delete(fields, name)
		if err := decoder.Decode(target); err != nil {
			return err
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return errs.BadRequest("incomplete sign request")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errs.BadRequest("unexpected data after sign request")
	}
	return nil
}

// Sign is an HTTP handler that reads a certificate request and an
// one-time-token (ott) from the body and creates a new certificate with the
// information in the certificate request.
func Sign(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Has("issuerGeneration") || r.URL.Query().Has("population") {
		render.Error(w, r, errs.BadRequest("issuer generation and population belong in the signing envelope"))
		return
	}
	if signRouted(w, r) {
		return
	}
	if signSLHProofV1IfSelected(w, r) {
		return
	}
	if signCompositeIfSelected(w, r) {
		return
	}
	if signSLHIfSelected(w, r) {
		return
	}
	var body SignRequest
	r.Body = http.MaxBytesReader(w, r.Body, config.MaxConfigurationFileSize)
	if err := readSignRequest(r.Body, &body, &body.CsrPEM); err != nil {
		render.Error(w, r, errs.BadRequestErr(err, "error reading request body"))
		return
	}

	logOtt(w, body.OTT)
	if err := body.Validate(); err != nil {
		render.Error(w, r, err)
		return
	}

	opts := provisioner.SignOptions{
		NotBefore:    body.NotBefore,
		NotAfter:     body.NotAfter,
		TemplateData: body.TemplateData,
	}

	ctx := r.Context()
	a := mustAuthority(ctx)

	ctx = provisioner.NewContextWithMethod(ctx, provisioner.SignMethod)
	signOpts, err := a.Authorize(ctx, body.OTT)
	if err != nil {
		render.Error(w, r, errs.UnauthorizedErr(err))
		return
	}

	certChain, err := a.SignWithContext(ctx, body.CsrPEM.CertificateRequest, opts, signOpts...)
	if err != nil {
		render.Error(w, r, errs.ForbiddenErr(err, "error signing certificate"))
		return
	}
	certChainPEM := certChainToPEM(certChain)
	var caPEM Certificate
	if len(certChainPEM) > 1 {
		caPEM = certChainPEM[1]
	}

	LogCertificate(w, certChain[0])
	render.JSONStatus(w, r, &SignResponse{
		ServerPEM:    certChainPEM[0],
		CaPEM:        caPEM,
		CertChainPEM: certChainPEM,
		TLSOptions:   a.GetTLSOptions(),
	}, http.StatusCreated)
}
