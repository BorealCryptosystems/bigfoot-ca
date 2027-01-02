// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	clientca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
)

func verifiedNativeResponse(ctx *cli.Context, response *api.SignResponse, spki []byte, maxBytes int64, at time.Time) (*x509.Certificate, error) {
	return verifiedNativeResponseWithAnchor(ctx, response, spki, maxBytes, at, nil)
}

func verifiedNativeResponseWithAnchor(ctx *cli.Context, response *api.SignResponse, spki []byte, maxBytes int64, at time.Time, root []byte) (*x509.Certificate, error) {
	if response == nil || len(response.CertChainPEM) < 2 || len(response.CertChainPEM) > maxCompositeCLIChainCertificates ||
		response.ServerPEM.Certificate == nil || response.CaPEM.Certificate == nil || len(spki) == 0 {
		return nil, errors.New("incomplete signature certificate response")
	}
	chain := make([][]byte, len(response.CertChainPEM))
	for i, c := range response.CertChainPEM {
		if c.Certificate == nil {
			return nil, errors.New("empty signature certificate")
		}
		chain[i] = c.Raw
	}
	if composite.CheckTransportChain(chain) != nil || !bytes.Equal(chain[0], response.ServerPEM.Raw) ||
		!bytes.Equal(chain[1], response.CaPEM.Raw) {
		return nil, errors.New("inconsistent certificate response")
	}
	limits := utils.SLHDERLimits(maxBytes)
	if len(root) == 0 {
		var err error
		root, err = signingAnchor(ctx, maxBytes, limits, at)
		if err != nil {
			return nil, err
		}
	}
	leaf, err := verifySigningChain(ctx, root, chain, limits, at)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) {
		return nil, errors.New("unexpected signing subject")
	}
	return leaf, nil
}

// The caller has verified the new path and SPKI. Compare the signed DER
// of both leaves, including SAN forms absent from the Go projection.
func checkMixedRenewalIdentity(old *x509.Certificate, issuer []byte, response *api.SignResponse) error {
	return checkSuccessorIdentity(old, issuer, response, false)
}

func checkSuccessorIdentity(old *x509.Certificate, issuer []byte, response *api.SignResponse, migration bool) error {
	if old == nil || response == nil || response.ServerPEM.Certificate == nil ||
		response.CaPEM.Certificate == nil || len(issuer) == 0 || (!migration && !bytes.Equal(issuer, response.CaPEM.Raw)) {
		return errors.New("renewal issuer is missing or changed")
	}
	before, err := x509.ParseCertificate(old.Raw)
	if err != nil {
		return errors.New("invalid previous certificate")
	}
	leaf, err := x509.ParseCertificate(response.ServerPEM.Raw)
	if err != nil || leaf.IsCA || (!migration && !bytes.Equal(before.RawIssuer, leaf.RawIssuer)) ||
		leaf.SerialNumber.Cmp(before.SerialNumber) == 0 || !sameCompositeSubject(before.RawSubject, before.Extensions, leaf) ||
		before.KeyUsage != leaf.KeyUsage || !sameCompositeExtension(before.Extensions, leaf.Extensions, compositeEKU) {
		return errors.New("renewal reused a serial or changed the certified identity")
	}
	return nil
}

func (r *renewer) verifyIssuedSignature(resp *api.SignResponse, spki []byte) error {
	limit, err := utils.SLHMaxBytes(r.signingContext)
	if err != nil {
		return err
	}
	if _, err := verifiedNativeResponseWithAnchor(r.signingContext, resp, spki, limit, time.Now(), r.successorRoot); err != nil {
		return err
	}
	// The chain is authenticated above. The issuance ID distinguishes a
	// managed response, and does not serve as proof of issuer identity.
	id, err := uuid.Parse(resp.IssuanceID)
	managed := err == nil && id != uuid.Nil && id.String() == resp.IssuanceID && !r.offline
	if !managed && len(r.successorRoot) != 0 {
		return errors.New("missing managed issuance ID")
	}
	return checkSuccessorIdentity(r.cert.Leaf, r.cert.Certificate[1], resp, managed)
}

// A CA signing anchor is distinct from the HTTPS trust bundle. Keep the
// inherited non-mixed path for operators who did not request an anchor.
func signNativeWithAnchor(ctx *cli.Context, flow *cautils.CertificateFlow, ott string, csr api.CertificateRequest, out string) (*api.SignResponse, error) {
	selected, group, err := flags.ParseIssuerSelection(ctx)
	if err != nil {
		return nil, err
	}
	if ctx.String("ca-root") == "" {
		return flow.SignWithResult(ctx, ott, csr, out)
	}
	if ctx.Bool("offline") {
		return nil, errors.New("pinned native signing requires an online request")
	}
	if err := selectSLHServiceRoot(ctx); err != nil {
		return nil, err
	}
	if err := newSignatureOutput(out); err != nil {
		return nil, err
	}
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return nil, err
	}
	anchor, err := readSLHRootCertificate(ctx.String("ca-root"), maxBytes)
	if err != nil || composite.ValidateMixedTrustAnchor(anchor, time.Now(), utils.SLHDERLimits(maxBytes)) != nil {
		return nil, errors.New("invalid signing trust anchor")
	}
	caURL, err := flags.ParseCaURLIfExists(ctx)
	if err != nil {
		return nil, err
	}
	jwt, err := token.ParseInsecure(ott)
	if err != nil {
		return nil, err
	}
	if caURL == "" && len(jwt.Payload.Audience) > 0 {
		caURL = jwt.Payload.Audience[0]
	}
	if caURL == "" {
		return nil, errors.New("missing CA URL")
	}
	client, err := cautils.NewOnlineClient(ctx, caURL, clientca.WithRootFile(ctx.String("root")))
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	before, after, err := flags.ParseTimeDuration(ctx)
	if err != nil {
		return nil, err
	}
	data, err := slhOnlineTemplateData(ctx, maxBytes)
	if err != nil {
		return nil, err
	}
	resp, err := client.SignSLHWithLimit(context.Background(), &api.SignRequest{
		IssuerGeneration: selected,
		Population:       group,
		CsrPEM:           csr, OTT: ott, NotBefore: before, NotAfter: after, TemplateData: data,
	}, maxBytes)
	if err != nil {
		return nil, err
	}
	leaf, err := verifiedNativeResponse(ctx, resp, csr.RawSubjectPublicKeyInfo, maxBytes, time.Now())
	if err != nil {
		return resp, err
	}
	if !sameCompositeSubject(csr.RawSubject, csr.Extensions, leaf) || utils.CheckSigningLeaf(ctx, csr.CertificateRequest, leaf) != nil {
		return resp, errors.New("certificate subject or SAN differs from the signed request")
	}
	return resp, installIssuedCertificate(out, compositeBundle(resp.CertChainPEM))
}

func newSignatureOutput(path string) error {
	if path == "" {
		return errors.New("missing certificate output path")
	}
	if dir, err := os.Stat(filepath.Dir(path)); err != nil || !dir.IsDir() {
		return errors.New("certificate output directory must already exist")
	}
	if _, err := os.Lstat(path); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// A supplied RFC 9909 CSR is never projected into a new request for signing.
func signSLHSubject(ctx *cli.Context, data []byte, maxBytes int64) (bool, error) {
	input := bytes.TrimSpace(utils.StripBOMPrefix(data))
	block, rest := pem.Decode(input)
	if block == nil || !casapi.HasSLHRequestKey(block.Bytes) {
		return false, nil
	}
	if block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.HasPrefix(input, []byte("-----BEGIN CERTIFICATE REQUEST-----")) || bytes.Count(input, []byte("-----BEGIN ")) != 1 ||
		ctx.Bool("offline") || ctx.String("kms") != "" || ctx.String("ca-root") == "" || ctx.IsSet("san") {
		return true, errors.New("a signed SLH CSR requires one PEM request, online issuance and --ca-root")
	}
	req, err := casapi.ParseSLHRequest(block.Bytes, utils.SLHDERLimits(maxBytes))
	if err != nil {
		return true, err
	}
	csr, err := req.SignatureProjection()
	if err != nil {
		return true, err
	}
	csr.Raw = req.RawDER()
	if err := utils.CheckCSRUsages(ctx, csr); err != nil {
		return true, err
	}
	if hasSignedACMEFiles(ctx) || ctx.IsSet("acme") {
		return true, issueProtectedNativeACME(ctx, csr)
	}
	ott := ctx.String("token")
	if ott == "" {
		flow, err := cautils.NewCertificateFlow(ctx, cautils.WithCertificateRequest(csr))
		if err != nil {
			return true, err
		}
		ott, err = flow.GenerateToken(ctx, csr.Subject.CommonName, mergeSans(nil, csr))
		if err != nil {
			return true, err
		}
	}
	jwt, err := token.ParseInsecure(ott)
	if err != nil || jwt.Payload.Type() != token.JWK || !strings.EqualFold(jwt.Payload.Subject, csr.Subject.CommonName) {
		return true, errors.New("a signed SLH CSR requires a matching JWK token or ACME")
	}
	response, err := signNativeWithAnchor(ctx, nil, ott, api.NewCertificateRequest(csr), ctx.Args().Get(1))
	if err := cautils.ReportIssuanceResult(ctx.App.Writer, response, err); err != nil {
		return true, err
	}
	ui.PrintSelected("Certificate", ctx.Args().Get(1))
	return true, nil
}

func issueProtectedNativeACME(ctx *cli.Context, csr *x509.CertificateRequest) error {
	if ctx.String("acme") == "" || ctx.String("ca-root") == "" || ctx.Bool("offline") || ctx.String("token") != "" ||
		ctx.String("kms") != "" || ctx.String("attestation-uri") != "" || ctx.Bool("no-password") || ctx.IsSet("set") || ctx.IsSet("set-file") ||
		ctx.String("x5c-cert") != "" || csr != nil && ctx.IsSet("san") {
		return errors.New("protected ACME issuance requires --acme and --ca-root without other authorization or template options")
	}
	if _, err := cautils.SignedACMEOrderFile(ctx); err != nil {
		return err
	}
	if err := selectSLHServiceRoot(ctx); err != nil {
		return err
	}
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	roots, err := slhReadLimited(ctx.String("root"), maxBytes)
	if err != nil {
		return err
	}
	if !x509.NewCertPool().AppendCertsFromPEM(roots) {
		return errors.New("invalid ACME HTTPS root bundle")
	}
	root, err := readSLHRootCertificate(ctx.String("ca-root"), maxBytes)
	if err != nil {
		return err
	}
	limits := utils.SLHDERLimits(maxBytes)
	if composite.ValidateMixedTrustAnchor(root, time.Now(), limits) != nil {
		return errors.New("invalid signing trust anchor")
	}
	out := ctx.Args().Get(1)
	if err := newSignatureOutput(out); err != nil {
		return err
	}
	if csr == nil {
		kty, curve, size, err := utils.GetKeyDetailsFromCLI(ctx, false, "kty", "curve", "size")
		if err != nil {
			return err
		}
		key, err := keyutil.GenerateSigner(kty, curve, size)
		if err != nil {
			return err
		}
		csr, err = cautils.NewNativeACMERequest(ctx, key)
		if err != nil {
			return err
		}
		if err := protectNativeSubjectKey(ctx, ctx.Args().Get(2), key); err != nil {
			return err
		}
	}
	chain, err := cautils.ACMENativeSignedCSR(ctx, csr, roots, maxBytes)
	if err != nil {
		return err
	}
	if err := validateACMEPath(ctx, root, chain, limits); err != nil {
		return err
	}
	if err := installIssuedCertificate(out, compositeBundle(compositeAPIChain(chain))); err != nil {
		return err
	}
	ui.PrintSelected("Certificate", out)
	return nil
}

func protectNativeSubjectKey(ctx *cli.Context, path string, key any) error {
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	password, err := slhReadPassword(ctx.String("password-file"), maxBytes)
	if err != nil || len(password) == 0 {
		return errors.New("a new subject key requires --password-file")
	}
	defer clear(password)
	if _, err := stageSignatureKey(path, key, password, maxBytes, false); err != nil {
		return err
	}
	ui.PrintSelected("Private Key", path)
	return nil
}
