// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"time"

	"github.com/urfave/cli"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
)

// signLocalComposite uses the operator-selected CA directly. Online issuer
// policy, audit and revocation storage require ca sign instead.
func signLocalComposite(ctx *cli.Context, input []byte, csr *x509.CertificateRequest, issuerPath, keyPath string, maxBytes int64) error {
	if ctx.String("kms") != "" || ctx.String("password-file") == "" {
		return errors.New("composite signing requires an encrypted local key and --password-file")
	}
	profile := ctx.String("profile")
	if (profile != profileLeaf && profile != profileIntermediateCA) || ctx.IsSet("template") ||
		ctx.IsSet("set") || ctx.IsSet("set-file") || profile == profileLeaf && ctx.IsSet("path-len") {
		return errors.New("composite signing requires the built-in leaf or intermediate-ca template")
	}
	if int64(len(input)) > maxBytes || !singleCompositeObject(input, "CERTIFICATE REQUEST", csr.Raw) {
		return errors.New("expected one bounded composite CSR")
	}
	limits := utils.CompositeDERLimits(maxBytes)
	request, err := composite.ParseCertificateRequest(csr.Raw, limits)
	if err != nil || request.VerifySignature(request.SubjectPublicKey()) != nil {
		return errors.New("invalid composite CSR or signature")
	}
	metadata, err := request.Metadata()
	if err != nil {
		return errors.New("unsupported composite CSR attributes")
	}
	metadata.PublicKey = request.SubjectPublicKey()

	encoded, err := utils.ReadFileWithCompositeLimit(issuerPath, maxBytes, nil)
	if err != nil {
		return err
	}
	der := encoded
	if block, _ := pem.Decode(encoded); block != nil {
		der = block.Bytes
	}
	if !singleCompositeObject(encoded, "CERTIFICATE", der) {
		return errors.New("expected one composite issuer certificate")
	}
	issuer, err := composite.ParseCertificate(der, limits)
	if err != nil {
		return errors.New("invalid composite issuer certificate")
	}
	parent, err := issuer.Metadata()
	now := time.Now()
	if err != nil || now.Before(parent.NotBefore) || !now.Before(parent.NotAfter) ||
		len(parent.UnhandledCriticalExtensions) != 0 {
		return errors.New("issuer is not current or has unsupported critical extensions")
	}
	// A single offline certificate cannot supply a complete name or policy
	// constraint path. Fail closed instead of ignoring supported restrictions.
	// RFC 5280 nameConstraints, policyConstraints, inhibitAnyPolicy and extendedKeyUsage.
	for _, ext := range parent.Extensions {
		if ext.Id.Equal([]int{2, 5, 29, 30}) || ext.Id.Equal([]int{2, 5, 29, 36}) ||
			ext.Id.Equal([]int{2, 5, 29, 54}) || ext.Id.Equal([]int{2, 5, 29, 37}) {
			return errors.New("restricted issuer requires online policy validation")
		}
	}
	if issuer.SubjectPublicKey().Profile() == request.Profile() && !request.SubjectPublicKey().Replaces(issuer.SubjectPublicKey()) {
		return errors.New("signing key components cannot be reused as subject key")
	}
	tpl, err := signingTemplate(ctx, metadata, parent, request)
	if err != nil {
		return err
	}
	if !ctx.IsSet("not-after") && tpl.NotAfter.After(parent.NotAfter) {
		tpl.NotAfter = parent.NotAfter
	}
	if tpl.NotBefore.Before(parent.NotBefore) || tpl.NotAfter.After(parent.NotAfter) ||
		!tpl.NotBefore.Before(tpl.NotAfter) || tpl.IsCA != (profile == profileIntermediateCA) {
		return errors.New("invalid composite certificate validity or CA role")
	}
	password, err := utils.ReadPasswordFromFile(ctx.String("password-file"))
	if err != nil {
		return err
	}
	defer clear(password)
	signer, err := localkey.OpenEncrypted(keyPath, issuer.SubjectPublicKey().Profile(), parent.RawSubjectPublicKeyInfo, password)
	if err != nil {
		return err
	}
	if err := casapi.ProveCompositeIssuer(issuer, signer); err != nil {
		return err
	}
	signed, err := signer.CreateCertificateFromIssuer(tpl, issuer, request.SubjectPublicKey(), limits)
	if err != nil {
		return err
	}
	issued, err := composite.ParseCertificate(signed, limits)
	if err != nil || issued.VerifySignature(issuer.SubjectPublicKey()) != nil ||
		issued.SubjectPublicKey().Profile() != request.Profile() ||
		!bytes.Equal(issued.SubjectPublicKey().Bytes(), request.SubjectPublicKey().Bytes()) {
		return errors.New("invalid composite issuance result")
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signed})
	if ctx.Bool("bundle") {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	n, err := ctx.App.Writer.Write(out)
	if err == nil && n != len(out) {
		return io.ErrShortWrite
	}
	return err
}

func singleCompositeObject(encoded []byte, label string, der []byte) bool {
	if bytes.Equal(encoded, der) {
		return len(der) > 0
	}
	encoded = bytes.TrimSpace(encoded)
	head := []byte("-----BEGIN " + label + "-----")
	if !bytes.HasPrefix(encoded, head) || bytes.Count(encoded, []byte("-----BEGIN ")) != 1 {
		return false
	}
	block, rest := pem.Decode(encoded)
	return block != nil && block.Type == label && len(block.Headers) == 0 && len(bytes.TrimSpace(rest)) == 0 && bytes.Equal(block.Bytes, der)
}
