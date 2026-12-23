// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// ACMECompositeCertificate submits a signed CSR without re-encoding it.
// serviceRoots authenticates the HTTPS endpoint. maxBytes limits PEM and DER.
// The returned exact DER matches the requested key and identifiers. Its
// certification path must be verified against the operator's signing anchor.
func ACMECompositeCertificate(ctx *cli.Context, provisioner string, request *composite.CertificateRequest,
	serviceRoots []byte, maxBytes int64,
) ([][]byte, error) {
	if ctx == nil || request == nil || maxBytes <= 0 || len(serviceRoots) == 0 ||
		int64(len(serviceRoots)) > maxBytes || len(request.RawDER()) > utils.CompositeDERLimits(maxBytes).MaxBytes ||
		request.VerifySignature(request.SubjectPublicKey()) != nil {
		return nil, errors.New("invalid composite ACME request, service root or limit")
	}
	csr, err := request.Metadata()
	if err != nil || len(csr.EmailAddresses) != 0 || len(csr.URIs) != 0 {
		return nil, errors.New("composite ACME requires a DNS or IP CSR")
	}
	flow, err := newACMEFlow(ctx, withCSR(csr), withProvisionerName(provisioner))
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
		return nil, errors.New("invalid composite ACME order identifiers")
	}
	chain, err := requestSignedACMEChain(ctx, flow, order, csr, serviceRoots, maxBytes)
	if err != nil {
		return nil, err
	}
	if len(chain) == 0 || composite.CheckTransportChain(chain) != nil {
		return nil, errors.New("invalid composite ACME chain size")
	}
	leaf, err := composite.ParseCompositeSubject(chain[0], utils.CompositeDERLimits(maxBytes))
	if err != nil {
		return nil, err
	}
	metadata, err := leaf.Metadata()
	if err != nil || !bytes.Equal(metadata.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return nil, errors.New("composite ACME certificate does not match the signed CSR")
	}
	if err := acme.ValidateIssuedOrderIdentifiers(&acme.Order{Identifiers: order.Identifiers}, metadata, csr); err != nil {
		return nil, err
	}
	return chain, nil
}
