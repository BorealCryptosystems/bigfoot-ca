package api

import (
	"crypto/x509"
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
)

const (
	authorizationHeader = "Authorization"
	bearerScheme        = "Bearer"
)

// Renew uses the information of certificate in the TLS connection to create a
// new one.
func Renew(w http.ResponseWriter, r *http.Request) {
	if successorRouted(w, r, false) {
		return
	}
	if renewSLHProofV1IfSelected(w, r) {
		return
	}
	if renewCompositeIfSelected(w, r, false) {
		return
	}
	if renewSLHIfSelected(w, r) {
		return
	}
	ctx := r.Context()

	// Get the leaf certificate from the peer or the token.
	cert, token, err := getPeerCertificate(r)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	// The token can be used by RAs to renew a certificate.
	if token != "" {
		ctx = authority.NewTokenContext(ctx, token)
		logOtt(w, token)
	}

	a := mustAuthority(ctx)
	if token == "" {
		if err := requireLocalIssuedTLSPeer(a, cert); err != nil {
			render.Error(w, r, errs.ForbiddenErr(err, "client certificate is not authorized"))
			return
		}
	}
	certChain, err := a.RenewContext(ctx, cert, nil)
	if err != nil {
		render.Error(w, r, errs.Wrap(http.StatusInternalServerError, err, "cahandler.Renew"))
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

func getPeerCertificate(r *http.Request) (*x509.Certificate, string, error) {
	// A TLS certificate can authenticate the transport alone. An explicit
	// renewal proof must be authorized, never ignored in favor of the peer.
	var peer *x509.Certificate
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		var err error
		peer, err = verifiedTLSPeer(r)
		if err != nil {
			return nil, "", errs.ForbiddenErr(err, "client certificate is not authorized")
		}
	}
	if values := r.Header.Values(authorizationHeader); len(values) > 0 {
		if len(values) != 1 {
			return nil, "", errs.BadRequest("ambiguous renewal authorization")
		}
		scheme, proof, ok := strings.Cut(values[0], " ")
		if !ok || !strings.EqualFold(scheme, bearerScheme) || proof == "" || strings.ContainsAny(proof, " \t,") {
			return nil, "", errs.BadRequest("invalid renewal authorization")
		}
		ctx := provisioner.NewContextWithMethod(r.Context(), provisioner.RenewMethod)
		leaf, err := mustAuthority(ctx).AuthorizeRenewToken(ctx, proof)
		return leaf, proof, err
	}
	if peer != nil {
		return peer, "", nil
	}
	return nil, "", errs.BadRequest("missing client certificate")
}
