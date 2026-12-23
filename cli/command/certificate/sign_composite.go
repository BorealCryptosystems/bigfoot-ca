// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"time"

	"github.com/urfave/cli"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhx509"
)

// This bounded probe only selects a route. The signing path validates
// the complete certificate and matches the signer's actual public key.
func localCompositeIssuer(path string) bool {
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return false
	}
	raw, readErr := io.ReadAll(io.LimitReader(file, utils.CompositePEMProbeBytes+1))
	if errors.Join(readErr, file.Close()) != nil {
		return false
	}
	if block, _ := pem.Decode(raw); block != nil {
		raw = block.Bytes
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return false
	}
	_, selected, _ := compositeProfileOID(cert.RawSubjectPublicKeyInfo)
	return selected
}

// signLocalComposite uses the operator-selected CA directly. Online issuer
// policy, audit and revocation storage require ca sign instead.
func signLocalComposite(ctx *cli.Context, input []byte, csr *x509.CertificateRequest, issuerPath, keyPath string, maxBytes int64) error {
	if ctx.String("kms") != "" || slhKMSKeyURI(keyPath) || ctx.String("password-file") == "" {
		return errors.New("composite signing requires an encrypted local key and --password-file")
	}
	profile := ctx.String("profile")
	if (profile != profileLeaf && profile != profileIntermediateCA) || ctx.IsSet("template") ||
		ctx.IsSet("set") || ctx.IsSet("set-file") || profile == profileLeaf && ctx.IsSet("path-len") {
		return errors.New("composite signing requires the built-in leaf or intermediate-ca template")
	}
	if int64(len(input)) > maxBytes || !singleCompositeObject(input, "CERTIFICATE REQUEST", csr.Raw) {
		return errors.New("expected one bounded CSR")
	}

	encoded, err := utils.ReadFileWithCompositeLimit(issuerPath, maxBytes, nil)
	if err != nil {
		return err
	}
	der := encoded
	if block, _ := pem.Decode(encoded); block != nil {
		der = block.Bytes
	}
	if !singleCompositeObject(encoded, "CERTIFICATE", der) {
		return errors.New("expected one issuer certificate")
	}
	if slhSPKI(csr.RawSubjectPublicKeyInfo) || hasRFC9909RequestSignature(csr.Raw) || certificateHasSLH(der) {
		slhMax, e := utils.SLHMaxBytes(ctx)
		if e != nil {
			return e
		}
		maxBytes = min(maxBytes, slhMax)
		if int64(len(input)) > maxBytes || int64(len(encoded)) > maxBytes {
			return errors.New("mixed certificate input exceeds the configured limit")
		}
	}
	limits := utils.CompositeDERLimits(maxBytes)
	var request *composite.CertificateRequest
	var slh *slhx509.Request
	metadata := csr
	if _, selected, _ := compositeProfileOID(csr.RawSubjectPublicKeyInfo); selected || hasRFC10073RequestSignature(csr.Raw) {
		request, err = composite.ParseCertificateRequest(csr.Raw, limits)
		if err != nil || request.VerifySignature(request.SubjectPublicKey()) != nil {
			return errors.New("invalid composite CSR or signature")
		}
		metadata, err = request.Metadata()
		if err != nil {
			return errors.New("unsupported composite CSR attributes")
		}
		metadata.PublicKey = request.SubjectPublicKey()
	} else if slhSPKI(csr.RawSubjectPublicKeyInfo) || hasRFC9909RequestSignature(csr.Raw) {
		slh, err = slhx509.ParseRequest(csr.Raw, limits.MaxBytes)
		if err != nil || slh.VerifySignature() != nil {
			return errors.New("invalid SLH-DSA CSR or signature")
		}
		metadata, err = slh.Metadata()
		if err != nil {
			return errors.New("invalid SLH-DSA CSR metadata")
		}
		metadata.PublicKey = slh.PublicKey()
	} else if len(csr.Raw) > limits.MaxBytes || csr.CheckSignature() != nil {
		return errors.New("invalid CSR or signature")
	}
	parent, err := composite.ParseMixedCertificate(der, limits)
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
	tpl, err := signingTemplate(ctx, metadata, parent, request, slh)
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
	if len(password) == 0 {
		return errors.New("empty issuer key password")
	}
	var signed []byte
	if key, ok := parent.PublicKey.(*composite.PublicKey); ok {
		issuer, e := composite.ParseCompositeIssuer(der, limits)
		if e != nil {
			return e
		}
		signer, e := localkey.OpenEncrypted(keyPath, key.Profile(), parent.RawSubjectPublicKeyInfo, password)
		if e != nil {
			return e
		}
		if e = casapi.ProveCompositeIssuer(issuer, signer); e != nil {
			return e
		}
		signed, err = composite.CreateMixedCertificate(tpl, der, metadata.PublicKey, signer, limits)
	} else {
		if request == nil {
			return errors.New("mixed signing requires a composite issuer or subject")
		}
		signer, e := readMixedIssuerKey(keyPath, password, maxBytes)
		if e != nil {
			return e
		}
		signed, err = composite.CreateCompositeSubjectCertificate(tpl, der, request.SubjectPublicKey(), signer, limits)
	}
	if err != nil {
		return err
	}
	issued, err := composite.ParseMixedCertificate(signed, limits)
	if err != nil || !bytes.Equal(issued.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) ||
		composite.CheckMixedIssuer(signed, der, limits) != nil {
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

func readMixedIssuerKey(path string, password []byte, maxBytes int64) (crypto.Signer, error) {
	data, err := readSLHLimited(path, maxBytes)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" || !singleCompositeObject(data, block.Type, block.Bytes) {
		return nil, errors.New("issuer requires one encrypted PKCS#8 key")
	}
	private, err := pemutil.Parse(data, pemutil.WithPassword(password))
	if err != nil {
		return nil, errors.New("cannot open issuer key")
	}
	signer, ok := private.(crypto.Signer)
	if !ok {
		return nil, errors.New("issuer key cannot sign")
	}
	return signer, nil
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
