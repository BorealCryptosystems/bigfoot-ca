package cautils

import (
	"context"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// CompositeAudience returns the configured audience for a local CA operation.
func (c *OfflineCA) CompositeAudience(path string) (string, error) {
	if c == nil {
		return "", errors.New("offline composite CA is unavailable")
	}
	audiences := c.config.Audience(path)
	if len(audiences) == 0 {
		return "", errors.New("offline composite CA audience is unavailable")
	}
	return audiences[0], nil
}

// SignComposite applies the real local authority's provisioner and signing
// rules to one complete RFC 10073 request, without an HTTP server.
func (c *OfflineCA) SignComposite(req *api.SignRequest) (*api.SignResponse, error) {
	if req != nil && (req.IssuerGeneration != nil || req.Population != nil) {
		return nil, errors.New("issuer or population selection requires an online managed authority")
	}
	if c == nil || c.authority == nil || req == nil ||
		req.CsrPEM.CertificateRequest == nil || req.OTT == "" {
		return nil, errors.New("offline composite CA is unavailable")
	}
	name, selected := c.authority.CompositeX509Profile()
	profile, err := composite.ProfileFromName(name)
	if !selected || err != nil || !profile.Available() {
		return nil, errors.New("offline CA is not configured for composite X.509")
	}
	request, err := casapi.ParseCompositeSubjectRequest(req.CsrPEM.Raw, composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
	})
	if err != nil {
		return nil, err
	}
	ctx := provisioner.NewContextWithMethod(context.Background(), provisioner.SignMethod)
	options, err := c.authority.Authorize(ctx, req.OTT)
	if err != nil {
		return nil, err
	}
	chain, err := c.authority.SignCompositeWithContext(ctx, request,
		provisioner.SignOptions{
			NotBefore: req.NotBefore, NotAfter: req.NotAfter,
			TemplateData: req.TemplateData,
		}, options...)
	if err != nil {
		return nil, err
	}
	return compositeOfflineResponse(chain)
}

// RenewComposite uses the same old-key proof and authority code as the HTTP
// endpoint. replacementDER is nil for renewal and a signed CSR for rekey.
func (c *OfflineCA) RenewComposite(token string, replacementDER []byte) (*api.SignResponse, error) {
	if c == nil || c.authority == nil {
		return nil, errors.New("offline composite CA is unavailable")
	}
	name, selected := c.authority.CompositeX509Profile()
	profile, err := composite.ProfileFromName(name)
	if !selected || err != nil || !profile.Available() {
		return nil, errors.New("offline CA is not configured for composite X.509")
	}
	var replacement *casapi.X509Request
	if replacementDER != nil {
		parsed, err := casapi.ParseCompositeSubjectRequest(replacementDER, composite.DERLimits{
			MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
		})
		if err != nil {
			return nil, err
		}
		replacement = &parsed
	}
	ctx := provisioner.NewContextWithMethod(context.Background(), provisioner.RenewMethod)
	chain, err := c.authority.RenewCompositeWithToken(ctx, token, replacement)
	if err != nil {
		return nil, err
	}
	return compositeOfflineResponse(chain)
}

func compositeOfflineResponse(chain []casapi.X509Certificate) (*api.SignResponse, error) {
	if len(chain) < 2 || len(chain) > 33 {
		return nil, errors.New("offline composite CA response requires a bounded leaf and issuer chain")
	}
	encoded := make([]api.Certificate, 0, len(chain))
	for _, item := range chain {
		certificate, err := x509.ParseCertificate(item.RawDER())
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, api.NewCertificate(certificate))
	}
	return &api.SignResponse{
		ServerPEM: encoded[0], CaPEM: encoded[1], CertChainPEM: encoded,
	}, nil
}
