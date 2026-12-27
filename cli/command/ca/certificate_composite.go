package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	clientca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
)

var compositeCLILimits = composite.DERLimits{
	MaxBytes: int(utils.CompositeDERMaxBytes), MaxDepth: 32, MaxElements: 10000,
}

func selectCompositeServiceRoot(ctx *cli.Context) error {
	if ctx.String("root") != "" {
		return nil
	}
	root := filepath.Join(step.Path(), "certs", "service_tls.crt")
	if _, err := os.Stat(root); err != nil {
		return errors.New("composite CA requires --root with the trusted service TLS root")
	}
	return ctx.Set("root", root)
}

func issueCompositeCertificate(ctx *cli.Context, flow *cautils.CertificateFlow,
	ott, subject string, sans []string, certPath, keyPath string,
) error {
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	limits := utils.CompositeDERLimits(maxBytes)
	if sameCompositePath(certPath, keyPath) {
		return errors.New("composite certificate and key paths must differ")
	}
	profile, err := composite.ProfileFromName(ctx.String("kty"))
	if err != nil {
		return err
	}
	if err := capability.CheckX509Profile(ctx.String("kty"), "softkms"); err != nil {
		return err
	}
	if ctx.IsSet("acme") || ctx.String("kms") != "" ||
		ctx.String("curve") != "" || ctx.IsSet("size") ||
		ctx.Bool("no-password") {
		return errors.New("composite certificate requires online local-key signing without ACME, KMS, curve or size options")
	}
	passwordPath := ctx.String("password-file")
	if passwordPath == "" {
		return errors.New("composite certificate requires --password-file for the encrypted key")
	}
	password, err := utils.ReadPasswordFromFile(passwordPath)
	if err != nil {
		return err
	}
	defer clear(password)
	if len(password) == 0 {
		return localkey.ErrPassword
	}
	template, err := flow.CreateSignTemplate(ott, subject, sans)
	if err != nil {
		return err
	}
	jwt, err := token.ParseInsecure(ott)
	if err != nil {
		return err
	}
	if jwt.Payload.Type() == token.JWK {
		if ctx.String("token") != "" && len(sans) != 0 {
			return errors.New("--token and --san are mutually exclusive")
		}
		if !strings.EqualFold(subject, template.Subject.CommonName) {
			return errors.New("token subject and certificate subject do not match")
		}
	}
	if err := newSignatureOutput(certPath); err != nil {
		return err
	}
	if _, err := signingAnchor(ctx, maxBytes, limits, time.Now()); err != nil {
		return err
	}
	spki, err := localkey.CreateEncrypted(keyPath, profile, password)
	if err != nil {
		return err
	}
	signer, err := localkey.OpenEncrypted(keyPath, profile, spki, password)
	if err != nil {
		return err
	}
	csrDER, err := signer.CreateCertificateRequest(template, limits)
	if err != nil {
		return err
	}
	csr, err := composite.ParseCertificateRequest(csrDER, limits)
	if err != nil || csr.Profile() != profile ||
		csr.VerifySignature(csr.SubjectPublicKey()) != nil {
		return errors.New("generated composite CSR is invalid")
	}
	if err := submitCompositeCSR(ctx, flow, ott, csr, certPath); err != nil {
		return err
	}
	ui.PrintSelected("Private Key", keyPath)
	return nil
}

func submitCompositeCSR(ctx *cli.Context, flow *cautils.CertificateFlow, ott string, csr *composite.CertificateRequest, certPath string) error {
	selected, err := flags.ParseIssuerGeneration(ctx)
	if err != nil {
		return err
	}
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	if err := newSignatureOutput(certPath); err != nil {
		return err
	}
	if _, err := signingAnchor(ctx, maxBytes, utils.CompositeDERLimits(maxBytes), time.Now()); err != nil {
		return err
	}
	jwt, err := token.ParseInsecure(ott)
	if err != nil {
		return err
	}
	notBefore, notAfter, err := flags.ParseTimeDuration(ctx)
	if err != nil {
		return err
	}
	templateData, err := flags.ParseTemplateData(ctx)
	if err != nil {
		return err
	}
	signRequest := &api.SignRequest{
		IssuerGeneration: selected,
		CsrPEM:           api.CertificateRequest{CertificateRequest: &x509.CertificateRequest{Raw: csr.RawDER()}},
		OTT:              ott, NotBefore: notBefore, NotAfter: notAfter,
		TemplateData: templateData,
	}
	var response *api.SignResponse
	if ctx.Bool("offline") {
		client, err := flow.GetClient(ctx, ott)
		if err != nil {
			return err
		}
		offline, ok := client.(*cautils.OfflineCA)
		if !ok {
			return errors.New("offline composite CA is unavailable")
		}
		response, err = offline.SignComposite(signRequest)
	} else {
		caURL, parseErr := flags.ParseCaURLIfExists(ctx)
		if parseErr != nil {
			return parseErr
		}
		if caURL == "" && len(jwt.Payload.Audience) != 0 {
			caURL = jwt.Payload.Audience[0]
		}
		if caURL == "" {
			return errors.New("composite certificate requires --ca-url")
		}
		client, clientErr := cautils.NewOnlineClient(ctx, caURL,
			clientca.WithRootFile(ctx.String("root")))
		if clientErr != nil {
			return clientErr
		}
		ui.PrintSelected("CA", caURL)
		response, err = client.SignCompositeWithLimit(context.Background(), signRequest, maxBytes)
	}
	if err != nil {
		return err
	}
	if err := validateCompositeSignResponse(ctx, csr.Profile(), csr.SubjectPublicKey(), response); err != nil {
		return err
	}
	request, err := csr.Metadata()
	if err != nil {
		return err
	}
	leaf, err := composite.ParseCompositeSubject(response.CertChainPEM[0].Raw, utils.CompositeDERLimits(maxBytes))
	if err != nil {
		return err
	}
	issued, err := leaf.Metadata()
	if err != nil {
		return err
	}
	if err := validateRequestedIdentity(ctx, request, issued); err != nil {
		return err
	}
	encoded := compositeBundle(response.CertChainPEM)
	if err := installIssuedCertificate(certPath, encoded); err != nil {
		return err
	}
	ui.PrintSelected("Certificate", certPath)
	return nil
}

func validateCompositeSignResponse(ctx *cli.Context, profile composite.Profile,
	publicKey *composite.PublicKey, response *api.SignResponse,
) error {
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	limits := utils.CompositeDERLimits(maxBytes)
	if response == nil || len(response.CertChainPEM) < 2 ||
		len(response.CertChainPEM) > maxCompositeCLIChainCertificates {
		return errors.New("composite CA response must contain a bounded leaf and issuer chain")
	}
	if response.ServerPEM.Certificate == nil || response.CaPEM.Certificate == nil {
		return errors.New("composite CA response has missing certificate fields")
	}
	for _, item := range response.CertChainPEM {
		if item.Certificate == nil {
			return errors.New("composite CA response has an empty chain entry")
		}
	}
	leafDER := response.CertChainPEM[0].Raw
	issuerDER := response.CertChainPEM[1].Raw
	if !bytes.Equal(response.ServerPEM.Raw, leafDER) ||
		!bytes.Equal(response.CaPEM.Raw, issuerDER) {
		return errors.New("composite CA response contains inconsistent certificate fields")
	}
	transportChain := make([][]byte, len(response.CertChainPEM))
	for i, certificate := range response.CertChainPEM {
		transportChain[i] = certificate.Raw
	}
	if err := composite.CheckTransportChain(transportChain); err != nil {
		return err
	}
	leaf, err := composite.ParseCompositeSubject(leafDER, limits)
	if err != nil || leaf.SubjectPublicKey().Profile() != profile ||
		publicKey == nil || publicKey.Profile() != profile || !bytes.Equal(leaf.SubjectPublicKey().Bytes(), publicKey.Bytes()) {
		return errors.New("composite CA response has an invalid subject key")
	}
	rootPath := ctx.String("ca-root")
	if rootPath == "" {
		rootPath = pki.GetRootCAPath()
	}
	rootDER, err := readCompositePublicCertificate(rootPath, maxBytes)
	if err != nil {
		return err
	}
	if err := composite.ValidateMixedTrustAnchor(rootDER, time.Now(), limits); err != nil {
		return errors.New("composite CA response is not bound to the trusted root")
	}
	path := make([][]byte, 0, len(response.CertChainPEM))
	for i := len(response.CertChainPEM) - 1; i >= 0; i-- {
		der := response.CertChainPEM[i].Raw
		if i == len(response.CertChainPEM)-1 && bytes.Equal(der, rootDER) {
			continue
		}
		path = append(path, der)
	}
	options := composite.ChainOptions{
		Time: time.Now(), DERLimits: limits,
		MaxCertificates: len(path) + 1, MaxCRLs: 1,
		MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
	metadata, err := leaf.Metadata()
	if err != nil || metadata.IsCA || metadata.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(metadata.UnknownExtKeyUsage) != 0 {
		return errors.New("composite CA response has invalid key usage")
	}
	expected, err := utils.ExpectedEKUs(ctx)
	if err != nil {
		return err
	}
	for _, usage := range expected {
		if !slices.Contains(metadata.ExtKeyUsage, usage) {
			return errors.New("composite certificate lacks a required usage")
		}
	}
	// Preserve the check of every additional declared usage against every issuer.
	purposes := metadata.ExtKeyUsage
	seen := make(map[x509.ExtKeyUsage]bool)
	for _, purpose := range purposes {
		switch purpose {
		case x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth,
			x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageEmailProtection,
			x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageOCSPSigning:
		default:
			return errors.New("composite CA response has unsupported extended key usage")
		}
		if seen[purpose] {
			return errors.New("composite CA response has duplicate extended key usage")
		}
		seen[purpose] = true
		options.Purpose = purpose
		if _, err := composite.VerifyMixedChainWithoutRevocation(rootDER, path, options); err != nil {
			return errors.New("composite CA response has an invalid certification path")
		}
	}
	return nil
}

func readCompositePublicCertificate(path string, maxBytes int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		_ = file.Close()
		return nil, errors.New("composite CA root exceeds the configured input limit")
	}
	encoded, readErr := io.ReadAll(io.LimitReader(file, maxBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	if int64(len(encoded)) > maxBytes {
		return nil, fmt.Errorf("composite CA root exceeds the configured input limit: %s", path)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("composite CA root must contain one certificate")
	}
	return block.Bytes, nil
}
