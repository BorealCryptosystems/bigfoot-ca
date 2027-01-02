// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
)

// CertificateAuthorization separates identity discovery from binding the new
// CSR. Template returns the requested identity; Token returns the credential
// to submit with that exact CSR. Neither method issues a certificate. Instances
// are constructed by PrepareCertificateAuthorization, not from serialized input.
type CertificateAuthorization interface {
	Template() (*x509.CertificateRequest, error)
	Token(*cli.Context, *x509.CertificateRequest) (string, error)
	certificateAuthorization()
}

type readyCertificateToken struct {
	flow     *CertificateFlow
	value    string
	subject  string
	sans     []string
	supplied bool
}

func (readyCertificateToken) certificateAuthorization() {}

func (a readyCertificateToken) Template() (*x509.CertificateRequest, error) {
	template, err := a.flow.CreateSignTemplate(a.value, a.subject, a.sans)
	if err != nil {
		return nil, err
	}
	jwt, err := token.ParseInsecure(a.value)
	if err != nil {
		return nil, err
	}
	if jwt.Payload.Type() == token.JWK {
		if a.supplied && len(a.sans) != 0 {
			return nil, errors.New("--token and --san are mutually exclusive")
		}
		if !strings.EqualFold(a.subject, template.Subject.CommonName) {
			return nil, errors.New("token subject and certificate subject do not match")
		}
	}
	return template, nil
}

func (a readyCertificateToken) Token(_ *cli.Context, _ *x509.CertificateRequest) (string, error) {
	return a.value, nil
}

type deferredJWKCertificateToken struct {
	provisioner *provisioner.JWK
	attributes  tokenAttrs
	generation  *string
	population  *string
}

func (deferredJWKCertificateToken) certificateAuthorization() {}

func (a deferredJWKCertificateToken) Template() (*x509.CertificateRequest, error) {
	names := a.attributes.sans
	if len(names) == 0 {
		names = []string{a.attributes.subject}
	}
	dns, ips, emails, uris := splitSANs(names)
	return &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: a.attributes.subject},
		DNSNames:       dns,
		IPAddresses:    ips,
		EmailAddresses: emails,
		URIs:           uris,
	}, nil
}

func (a deferredJWKCertificateToken) Token(ctx *cli.Context, csr *x509.CertificateRequest) (string, error) {
	if csr == nil || len(csr.Raw) == 0 {
		return "", errors.New("certificate authorization requires the exact CSR")
	}
	attributes := a.attributes
	attributes.signingOptions = []token.Options{token.WithFingerprint(csr)}
	if a.generation != nil {
		attributes.signingOptions = append(attributes.signingOptions, token.WithClaim("issuerGeneration", *a.generation))
	}
	if a.population != nil {
		attributes.signingOptions = append(attributes.signingOptions, token.WithClaim("population", *a.population))
	}
	return generateJWKToken(ctx, a.provisioner, SignType, attributes)
}

// PrepareCertificateAuthorization discovers the selected provisioner once.
// For an online JWK it defers credential signing until Token receives the CSR,
// including when the issuer is selected by the server's default. Other
// provisioners and supplied tokens retain their identity-discovery behavior.
// It uses the configured CA and existing provisioner endpoints, performs no
// issuance or retry, and keeps no subject or provisioner private key here.
func (f *CertificateFlow) PrepareCertificateAuthorization(ctx *cli.Context, supplied, subject string, sans []string) (CertificateAuthorization, error) {
	selected, group, err := flags.ParseIssuerSelection(ctx)
	if err != nil {
		return nil, err
	}
	if (selected != nil || group != nil) && f.offline {
		return nil, errors.New("issuer or population selection requires an online managed authority")
	}
	sans = slices.Clone(sans)
	if supplied != "" || f.offline {
		value := supplied
		if value == "" {
			value, err = f.GenerateToken(ctx, subject, sans)
			if err != nil {
				return nil, err
			}
		}
		return readyCertificateToken{
			flow:     f,
			value:    value,
			subject:  subject,
			sans:     sans,
			supplied: ctx.String("token") != "",
		}, nil
	}
	caURL, err := flags.ParseCaURLIfExists(ctx)
	if err != nil {
		return nil, err
	}
	if caURL == "" {
		return nil, errs.RequiredUnlessFlag(ctx, "ca-url", "token")
	}
	root := ctx.String("root")
	if root == "" {
		root = pki.GetRootCAPath()
		if _, err := os.Stat(root); err != nil {
			return nil, errs.RequiredUnlessFlag(ctx, "root", "token")
		}
	}
	if subject == "" {
		subject, err = ui.Prompt("What DNS names or IP addresses would you like to use? (e.g. internal.example.invalid)", ui.WithValidateNotEmpty())
		if err != nil {
			return nil, err
		}
	}
	audience, err := parseAudience(ctx, SignType)
	if err != nil {
		return nil, err
	}
	provisioners, err := OnlineProvisioners(ctx, caURL, root)
	if err != nil {
		return nil, err
	}
	p, err := provisionerPrompt(ctx, provisioners)
	if err != nil {
		return nil, err
	}
	attributes := tokenAttrs{
		subject:  subject,
		sans:     sans,
		caURL:    caURL,
		root:     root,
		audience: audience,
	}
	if jwk, ok := p.(*provisioner.JWK); ok {
		return deferredJWKCertificateToken{
			provisioner: jwk,
			attributes:  attributes,
			generation:  selected,
			population:  group,
		}, nil
	}
	if selected != nil || group != nil {
		return nil, errors.New("issuer or population selection requires a JWK provisioner")
	}
	value, err := tokenForProvisioner(ctx, p, SignType, attributes)
	if err != nil {
		return nil, err
	}
	return readyCertificateToken{
		flow:    f,
		value:   value,
		subject: subject,
		sans:    sans,
	}, nil
}

// CreateAuthorizedSignRequest creates a classical or ML-DSA subject key and
// CSR, then obtains its authorization. The caller owns the key and must protect
// it before submitting the request. This method sends no issuance request.
func (f *CertificateFlow) CreateAuthorizedSignRequest(ctx *cli.Context, authorization CertificateAuthorization) (*api.SignRequest, crypto.PrivateKey, error) {
	if authorization == nil {
		return nil, nil, errors.New("missing certificate authorization")
	}
	template, err := authorization.Template()
	if err != nil {
		return nil, nil, err
	}
	request, key, err := createSignRequest(ctx, template, "")
	if err != nil {
		return nil, nil, err
	}
	request.OTT, err = authorization.Token(ctx, request.CsrPEM.CertificateRequest)
	if err != nil {
		return nil, nil, err
	}
	request.IssuerGeneration, request.Population, err = flags.ParseIssuerSelection(ctx)
	if err != nil {
		return nil, nil, err
	}
	return request, key, nil
}
