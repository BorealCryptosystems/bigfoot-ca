// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// NewNativeACMERequest signs the requested DNS and IP identifiers with the
// supplied classical or ML-DSA key. It creates no order or account.
func NewNativeACMERequest(ctx *cli.Context, key crypto.Signer) (*x509.CertificateRequest, error) {
	if ctx == nil || key == nil {
		return nil, errors.New("missing ACME subject key")
	}
	subject := ctx.Args().Get(0)
	flow, err := newACMEFlow(ctx, withSubjectSANs(subject, ctx.StringSlice("san")))
	if err != nil {
		return nil, err
	}
	_, dns, ips, err := createNewOrderRequest(ctx, flow.acmeDir, subject, flow.sans)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: subject}, DNSNames: dns, IPAddresses: ips,
	}, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificateRequest(der)
}

// ACMENativeSignedCSR submits the original signed PKCS#10 bytes with a
// protected account. The issuer may use a different family. The returned
// leaf-first chain is untrusted until verified against the signing anchor.
func ACMENativeSignedCSR(ctx *cli.Context, csr *x509.CertificateRequest, roots []byte, maxBytes int64) ([][]byte, error) {
	if ctx == nil || csr == nil || len(csr.Raw) == 0 || len(csr.Raw) > 1<<20 || len(roots) == 0 || int64(len(roots)) > maxBytes {
		return nil, errors.New("invalid ACME CSR or service trust bundle")
	}
	limits := utils.SLHDERLimits(maxBytes)
	req, err := casapi.ParseNativeOrSLHRequest(csr.Raw, limits)
	if err != nil {
		return nil, err
	}
	verified, err := req.SignatureProjection()
	if err != nil || len(verified.EmailAddresses) != 0 || len(verified.URIs) != 0 {
		return nil, errors.New("protected ACME requires a signed DNS or IP CSR")
	}
	verified.Raw = req.RawDER()
	flow, err := newACMEFlow(ctx, withCSR(verified))
	if err != nil {
		return nil, err
	}
	subject := flow.subject
	if subject == "" && len(flow.sans) > 0 {
		subject = flow.sans[0]
	}
	payload, _, _, err := createNewOrderRequest(ctx, flow.acmeDir, subject, flow.sans)
	if err != nil {
		return nil, err
	}
	order, ok := payload.(acmeapi.NewOrderRequest)
	if !ok || order.Validate() != nil {
		return nil, errors.New("invalid ACME identifiers")
	}
	chain, err := requestSignedACMEChain(ctx, flow, order, verified, roots, maxBytes)
	if err != nil {
		return nil, err
	}
	if len(chain) == 0 || composite.CheckTransportChain(chain) != nil {
		return nil, errors.New("invalid ACME certificate chain")
	}
	leaf, err := composite.ParseMixedCertificate(chain[0], limits)
	if err != nil || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, verified.RawSubjectPublicKeyInfo) ||
		acme.ValidateIssuedOrderIdentifiers(&acme.Order{Identifiers: order.Identifiers}, leaf, verified) != nil {
		return nil, errors.New("ACME certificate does not match the signed request")
	}
	return chain, nil
}
