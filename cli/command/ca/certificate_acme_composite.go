// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func hasSignedACMEFiles(ctx *cli.Context) bool {
	return ctx.IsSet("acme-account-file") || ctx.IsSet("acme-account-password-file") || ctx.IsSet("order-file")
}

func checkCompositeACMEOptions(ctx *cli.Context, provisioner string) error {
	if ctx.Bool("offline") || ctx.Bool("no-password") || ctx.String("token") != "" ||
		ctx.String("kms") != "" || ctx.String("attestation-uri") != "" ||
		ctx.IsSet("curve") || ctx.IsSet("crv") || ctx.IsSet("size") || ctx.IsSet("set") || ctx.IsSet("set-file") ||
		(ctx.String("acme") == "" && provisioner == "") {
		return errors.New("composite ACME requires an online directory without token, KMS, attestation or template options")
	}
	_, err := cautils.SignedACMEOrderFile(ctx)
	return err
}

func issueACMECompositeCertificate(ctx *cli.Context, provisioner string) error {
	if err := checkCompositeACMEOptions(ctx, provisioner); err != nil {
		return err
	}
	subject, certPath, keyPath := ctx.Args().Get(0), ctx.Args().Get(1), ctx.Args().Get(2)
	passwordPath := ctx.String("password-file")
	if subject == "" || passwordPath == "" || keyPath == "" || certPath == "" ||
		sameCompositePath(certPath, keyPath) || sameCompositePath(passwordPath, keyPath) || sameCompositePath(passwordPath, certPath) {
		return errors.New("composite ACME requires distinct certificate, key and --password-file paths")
	}
	for _, path := range []string{certPath, keyPath} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("composite ACME requires new output paths: %w", os.ErrExist)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	profile, err := composite.ProfileFromName(ctx.String("kty"))
	if err != nil || !profile.Available() {
		return composite.ErrProfile
	}
	names := slices.Clone(ctx.StringSlice("san"))
	if !slices.Contains(names, subject) {
		names = append(names, subject)
	}
	dns, ips, emails, uris := x509util.SplitSANs(names)
	if len(emails) != 0 || len(uris) != 0 {
		return errors.New("ACME accepts only DNS or IP subject identifiers")
	}
	password, err := utils.ReadPasswordFromFile(passwordPath)
	if err != nil {
		return err
	}
	defer clear(password)
	spki, err := localkey.CreateEncrypted(keyPath, profile, password)
	if err != nil {
		return err
	}
	signer, err := localkey.OpenEncrypted(keyPath, profile, spki, password)
	if err != nil {
		return err
	}
	limits := utils.CompositeDERLimits(maxBytes)
	der, err := signer.CreateCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: subject}, DNSNames: dns, IPAddresses: ips,
	}, limits)
	if err != nil {
		return err
	}
	request, err := composite.ParseCertificateRequest(der, limits)
	if err != nil || request.Profile() != profile || request.VerifySignature(signer.PublicKey()) != nil {
		return errors.New("invalid generated composite ACME request")
	}
	if err := submitACMECompositeCSR(ctx, provisioner, request, certPath); err != nil {
		return fmt.Errorf("encrypted key saved but composite ACME issuance did not complete: %w", err)
	}
	ui.PrintSelected("Private Key", keyPath)
	return nil
}

func submitACMECompositeCSR(ctx *cli.Context, provisioner string, request *composite.CertificateRequest, certPath string) error {
	if err := checkCompositeACMEOptions(ctx, provisioner); err != nil {
		return err
	}
	if _, err := os.Lstat(certPath); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	roots, err := utils.ReadCompositeFile(ctx.String("root"), maxBytes)
	if err != nil {
		return err
	}
	anchorPath := ctx.String("ca-root")
	if anchorPath == "" {
		anchorPath = pki.GetRootCAPath()
	}
	anchor, err := readCompositePublicCertificate(anchorPath, maxBytes)
	if err != nil {
		return err
	}
	limits := utils.CompositeDERLimits(maxBytes)
	if err := composite.ValidateMixedTrustAnchor(anchor, time.Now(), limits); err != nil {
		return errors.New("invalid composite ACME signing anchor")
	}
	chain, err := cautils.ACMECompositeCertificate(ctx, provisioner, request, roots, maxBytes)
	if err != nil {
		return err
	}
	path := make([][]byte, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		if i == len(chain)-1 && bytes.Equal(chain[i], anchor) {
			continue
		}
		path = append(path, chain[i])
	}
	options := composite.ChainOptions{
		Time: time.Now(), DERLimits: limits, Purpose: x509.ExtKeyUsageServerAuth,
		MaxCertificates: len(path) + 1, MaxCRLs: 1, MaxPolicyWork: 10000, MaxNameWork: 10000,
	}
	if _, err := composite.VerifyMixedChainWithoutRevocation(anchor, path, options); err != nil {
		return errors.New("invalid composite ACME server certificate path")
	}
	var output bytes.Buffer
	for _, der := range chain {
		if err := pem.Encode(&output, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return err
		}
	}
	if err := writeSLHACMEOutput(certPath, output.Bytes()); err != nil {
		return err
	}
	ui.PrintSelected("Certificate", certPath)
	return nil
}
