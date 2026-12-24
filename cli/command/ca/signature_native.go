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
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	clientca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
)

func verifiedNativeResponse(ctx *cli.Context, response *api.SignResponse, spki []byte, maxBytes int64, at time.Time) (*x509.Certificate, error) {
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
	anchor := ctx.String("ca-root")
	if anchor == "" {
		anchor = pki.GetRootCAPath()
	}
	root, err := readSLHRootCertificate(anchor, maxBytes)
	if err != nil {
		return nil, err
	}
	limits := utils.SLHDERLimits(maxBytes)
	if err := composite.ValidateMixedTrustAnchor(root, at, limits); err != nil {
		return nil, errors.New("invalid signing anchor")
	}
	path := make([][]byte, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		if i == len(chain)-1 && bytes.Equal(chain[i], root) {
			continue
		}
		path = append(path, chain[i])
	}
	opts := composite.ChainOptions{Time: at, DERLimits: limits, MaxCertificates: len(path) + 1,
		MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000}
	for _, purpose := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth,
		x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageEmailProtection, x509.ExtKeyUsageTimeStamping,
		x509.ExtKeyUsageOCSPSigning} {
		opts.Purpose = purpose
		verified, err := composite.VerifyMixedChainWithoutRevocation(root, path, opts)
		if err != nil || len(verified) != len(path)+1 {
			continue
		}
		leaf := verified[len(path)]
		if leaf == nil || leaf.IsCA || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, spki) ||
			!bytes.Equal(leaf.Raw, chain[0]) {
			return nil, errors.New("unexpected signing subject")
		}
		return leaf, nil
	}
	return nil, errors.New("signature certificate path does not match the signing anchor")
}

// The caller has verified the new path and SPKI. Compare the signed DER
// of both leaves, including SAN forms absent from the Go projection.
func checkMixedRenewalIdentity(old *x509.Certificate, issuer []byte, response *api.SignResponse) error {
	if old == nil || response == nil || response.ServerPEM.Certificate == nil ||
		response.CaPEM.Certificate == nil || len(issuer) == 0 || !bytes.Equal(issuer, response.CaPEM.Raw) {
		return errors.New("renewal issuer is missing or changed")
	}
	before, err := x509.ParseCertificate(old.Raw)
	if err != nil {
		return errors.New("invalid previous certificate")
	}
	leaf, err := x509.ParseCertificate(response.ServerPEM.Raw)
	if err != nil || leaf.IsCA || !bytes.Equal(before.RawIssuer, leaf.RawIssuer) ||
		leaf.SerialNumber.Cmp(before.SerialNumber) == 0 || !sameCompositeSubject(before.RawSubject, before.Extensions, leaf) ||
		before.KeyUsage != leaf.KeyUsage || !sameCompositeExtension(before.Extensions, leaf.Extensions, compositeEKU) {
		return errors.New("renewal reused a serial or changed the certified identity")
	}
	return nil
}

func (r *renewer) verifyIssuedSignature(resp *api.SignResponse, spki []byte) error {
	if err := validateSLHResponseSPKI(r.signingContext, spki, resp); err != nil {
		return err
	}
	return checkMixedRenewalIdentity(r.cert.Leaf, r.cert.Certificate[1], resp)
}

// A CA signing anchor is distinct from the HTTPS trust bundle. Keep the
// inherited non-mixed path for operators who did not request an anchor.
func signNativeWithAnchor(ctx *cli.Context, flow *cautils.CertificateFlow, ott string, csr api.CertificateRequest, out string) error {
	if ctx.String("ca-root") == "" {
		return flow.Sign(ctx, ott, csr, out)
	}
	if ctx.Bool("offline") {
		return errors.New("pinned native signing requires an online request")
	}
	if err := selectSLHServiceRoot(ctx); err != nil {
		return err
	}
	if err := newSignatureOutput(out); err != nil {
		return err
	}
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	anchor, err := readSLHRootCertificate(ctx.String("ca-root"), maxBytes)
	if err != nil || composite.ValidateMixedTrustAnchor(anchor, time.Now(), utils.SLHDERLimits(maxBytes)) != nil {
		return errors.New("invalid signing trust anchor")
	}
	caURL, err := flags.ParseCaURLIfExists(ctx)
	if err != nil {
		return err
	}
	jwt, err := token.ParseInsecure(ott)
	if err != nil {
		return err
	}
	if caURL == "" && len(jwt.Payload.Audience) > 0 {
		caURL = jwt.Payload.Audience[0]
	}
	if caURL == "" {
		return errors.New("missing CA URL")
	}
	client, err := cautils.NewOnlineClient(ctx, caURL, clientca.WithRootFile(ctx.String("root")))
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	before, after, err := flags.ParseTimeDuration(ctx)
	if err != nil {
		return err
	}
	data, err := slhOnlineTemplateData(ctx, maxBytes)
	if err != nil {
		return err
	}
	resp, err := client.SignSLHWithLimit(context.Background(), &api.SignRequest{
		CsrPEM: csr, OTT: ott, NotBefore: before, NotAfter: after, TemplateData: data,
	}, maxBytes)
	if err != nil {
		return err
	}
	leaf, err := verifiedNativeResponse(ctx, resp, csr.RawSubjectPublicKeyInfo, maxBytes, time.Now())
	if err != nil {
		return err
	}
	if !sameCompositeSubject(csr.RawSubject, csr.Extensions, leaf) {
		return errors.New("certificate subject or SAN differs from the signed request")
	}
	return writeSLHACMEOutput(out, compositeBundle(resp.CertChainPEM))
}

func newSignatureOutput(path string) error {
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
	if hasSignedACMEFiles(ctx) || ctx.IsSet("acme") {
		return true, issueProtectedNativeACME(ctx, csr)
	}
	ott := ctx.String("token")
	jwt, err := token.ParseInsecure(ott)
	if err != nil || jwt.Payload.Type() != token.JWK || !strings.EqualFold(jwt.Payload.Subject, csr.Subject.CommonName) {
		return true, errors.New("a signed SLH CSR requires a matching JWK token or ACME")
	}
	if err := signNativeWithAnchor(ctx, nil, ott, api.NewCertificateRequest(csr), ctx.Args().Get(1)); err != nil {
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
	if err := verifySLHACMEPath(root, chain, limits); err != nil {
		return err
	}
	if err := writeSLHACMEOutput(out, compositeBundle(compositeAPIChain(chain))); err != nil {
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
