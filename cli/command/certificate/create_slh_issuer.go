// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/cryptoutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

// issuerHasSLHSubjectKey is a bounded routing probe only. The selected
// constructor reparses and validates the complete issuer certificate.
func issuerHasSLHSubjectKey(path string) bool {
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return false
	}
	probe, readErr := io.ReadAll(io.LimitReader(file,
		utils.CompositePEMProbeBytes+1))
	closeErr := file.Close()
	if errors.Join(readErr, closeErr) != nil ||
		int64(len(probe)) > utils.CompositePEMProbeBytes {
		return false
	}
	block, _ := pem.Decode(utils.StripBOMPrefix(probe))
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	_, err = slhdsa.ParseSPKI(certificate.RawSubjectPublicKeyInfo)
	return err == nil
}

func createCertificateWithSLHIssuer(ctx *cli.Context, subject,
	certificatePath, keyPath string,
) error {
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	role := ctx.String("profile")
	if role == "" {
		role = profileLeaf
	}
	if role != profileLeaf && role != profileIntermediateCA {
		return errors.New("SLH issuer requires a leaf or intermediate certificate")
	}
	if ctx.Bool("bundle") && role != profileLeaf {
		return errors.New("--bundle requires the leaf profile")
	}
	if ctx.String("ca-key") == "" {
		return errors.New("SLH issuer requires --ca-key")
	}
	for _, output := range []string{certificatePath, keyPath} {
		if output == "" {
			continue
		}
		for _, input := range []string{
			ctx.String("ca"), ctx.String("ca-key"),
			ctx.String("ca-password-file"), ctx.String("password-file"),
			ctx.String("template"), ctx.String("key"),
		} {
			if input != "" && slhPathsAlias(output, input) {
				return errors.New("SLH certificate output aliases an input file")
			}
		}
	}
	if keyPath != "" && slhPathsAlias(certificatePath, keyPath) {
		return errors.New("certificate and key outputs alias")
	}
	issuerDER, err := readSLHOfflineIssuer(ctx.String("ca"), maxBytes)
	if err != nil {
		return err
	}
	signer, err := slhOfflineIssuerSigner(ctx.String("ca-kms"),
		ctx.String("ca-key"), ctx.String("ca-password-file"), maxBytes)
	if err != nil {
		return err
	}
	if _, ok := signer.Public().(*slhdsa.PublicKey); !ok {
		return errors.New("selected issuer key is not SLH-DSA")
	}
	public, private, err := parseOrCreateKey(ctx)
	if err != nil {
		return err
	}
	if private == nil && !ctx.Bool("skip-csr-signature") {
		return errors.New("--skip-csr-signature is required with a public key")
	}
	template, validity, err := slhOfflineTemplate(ctx, subject, role,
		maxBytes)
	if err != nil {
		return err
	}
	notBefore, ok := flags.ParseTimeOrDuration(ctx.String("not-before"))
	if !ok {
		return errors.New("invalid --not-before")
	}
	notAfter, ok := flags.ParseTimeOrDuration(ctx.String("not-after"))
	if !ok {
		return errors.New("invalid --not-after")
	}
	if notBefore.IsZero() {
		notBefore = time.Now()
	}
	if notAfter.IsZero() {
		notAfter = notBefore.Add(validity)
	}
	if notAfter.Before(notBefore) {
		return errors.New("certificate validity is invalid")
	}
	template.NotBefore = notBefore
	template.NotAfter = notAfter
	der, err := composite.CreateSLHCertificateFromIssuer(template,
		issuerDER, public, signer, utils.SLHDERLimits(maxBytes))
	if err != nil {
		return err
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return errors.New("generated certificate is invalid")
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if ctx.Bool("bundle") {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: issuerDER,
		})...)
	}
	if keyPath != "" && private != nil && !cryptoutil.IsKMSSigner(private) {
		if err := savePrivateKey(ctx, keyPath, private, ctx.Bool("no-password")); err != nil {
			return err
		}
	}
	if err := fileutil.WriteFile(certificatePath, encoded, 0o600); err != nil {
		return err
	}
	ui.Printf("Your certificate has been saved in %s.\n", certificatePath)
	if keyPath != "" {
		ui.Printf("Your private key has been saved in %s.\n", keyPath)
	}
	return nil
}
