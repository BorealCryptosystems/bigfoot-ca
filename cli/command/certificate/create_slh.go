// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func createSLHCertificateRequest(ctx *cli.Context, subject, csrPath, keyPath string) error {
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	limits := utils.SLHDERLimits(maxBytes)
	if slhPathsAlias(csrPath, keyPath) {
		return errors.New("SLH CSR output cannot overwrite the private key")
	}
	var profile slhdsa.Profile
	for _, candidate := range slhdsa.Profiles() {
		if candidate.String() == ctx.String("kty") {
			profile = candidate
			break
		}
	}
	if profile.String() != ctx.String("kty") {
		return slhdsa.ErrProfile
	}
	if !ctx.Bool("csr") || ctx.String("key") != "" || keyPath == "" ||
		ctx.Bool("no-password") || ctx.Bool("bundle") ||
		ctx.IsSet("ca") || ctx.IsSet("ca-key") ||
		ctx.IsSet("ca-password-file") || ctx.IsSet("not-before") ||
		ctx.IsSet("not-after") || ctx.IsSet("curve") ||
		ctx.IsSet("size") || ctx.Bool("skip-csr-signature") {
		return errors.New("SLH certificate create requires --csr, a new encrypted local key, and no CA signing options")
	}
	if selected := ctx.String("profile"); selected != "" && selected != profileLeaf {
		return errors.New("SLH CSR requires the leaf profile")
	}
	passwordPath := ctx.String("password-file")
	if passwordPath == "" || slhPathsAlias(csrPath, passwordPath) ||
		slhPathsAlias(keyPath, passwordPath) {
		return errors.New("SLH CSR requires a separate --password-file")
	}
	password, err := slhOfflinePassword(passwordPath, maxBytes)
	if err != nil {
		return err
	}
	defer clear(password)
	if len(password) == 0 {
		return errors.New("SLH key password is empty")
	}
	sans := ctx.StringSlice("san")
	if len(sans) == 0 {
		sans = []string{subject}
	}
	template := ctx.String("template")
	if template == "" {
		template = x509util.DefaultCertificateRequestTemplate
	} else if ctx.IsSet("profile") {
		return errors.New("--profile and --template are mutually exclusive")
	} else {
		encoded, err := readSLHLimited(template, maxBytes)
		if err != nil {
			return err
		}
		template = string(encoded)
	}
	userData, err := flags.GetTemplateDataWithReader(ctx,
		func(path string) ([]byte, error) {
			return readSLHLimited(path, maxBytes)
		})
	if err != nil {
		return err
	}
	key, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		return err
	}
	data := x509util.CreateTemplateData(subject, sans)
	data.SetUserData(userData)
	request, err := x509util.NewCertificateRequest(key,
		x509util.WithTemplate(template, data))
	if err != nil {
		return err
	}
	if request.SignatureAlgorithm != 0 {
		return errors.New("SLH CSR template must not select a classical signature algorithm")
	}
	certificate := request.GetCertificate().GetCertificate()
	csrDER, err := composite.CreateSLHCertificateRequest(&x509.CertificateRequest{
		Subject: certificate.Subject, RawSubject: certificate.RawSubject,
		DNSNames: certificate.DNSNames, IPAddresses: certificate.IPAddresses,
		EmailAddresses: certificate.EmailAddresses, URIs: certificate.URIs,
		ExtraExtensions: certificate.ExtraExtensions,
	}, key, limits)
	if err != nil {
		return err
	}
	if _, err := composite.ParseSLHCertificateRequest(csrDER, limits); err != nil {
		return errors.New("generated SLH CSR is invalid")
	}
	block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		return errors.New("SLH private key encryption failed")
	}
	if err := fileutil.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		return err
	}
	if err := fileutil.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csrDER,
	}), 0o600); err != nil {
		return err
	}
	ui.PrintSelected("Certificate request", csrPath)
	ui.PrintSelected("Private Key", keyPath)
	return nil
}
