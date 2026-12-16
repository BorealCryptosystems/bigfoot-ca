// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"time"
	"unicode"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/urfave/cli"
)

func createSLHCertificateOffline(ctx *cli.Context,
	subject, certificatePath, keyPath string,
) error {
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	limits := utils.SLHDERLimits(maxBytes)
	existingKeyPath := ctx.String("key")
	newKey := existingKeyPath == ""
	if ctx.String("kms") != "" || ctx.Bool("no-password") ||
		ctx.IsSet("curve") || ctx.IsSet("size") {
		return errors.New("unsupported SLH certificate key option")
	}
	if newKey {
		if keyPath == "" || slhPathsAlias(certificatePath, keyPath) {
			return errors.New("SLH certificate and new private key need separate output files")
		}
	} else {
		if keyPath != "" || slhPathsAlias(certificatePath, existingKeyPath) {
			return errors.New("SLH certificate output must be separate from the existing key")
		}
	}
	passwordPath := ctx.String("password-file")
	if newKey && passwordPath == "" {
		return errors.New("new SLH private key requires --password-file")
	}
	if passwordPath != "" && slhPathsAlias(passwordPath, certificatePath) {
		return errors.New("SLH certificate requires a separate --password-file")
	}
	if newKey && slhPathsAlias(passwordPath, keyPath) {
		return errors.New("SLH certificate requires a separate --password-file")
	}
	for _, input := range []string{
		ctx.String("ca"),
		ctx.String("ca-key"),
		ctx.String("ca-password-file"),
		ctx.String("template"),
	} {
		if input == "" {
			continue
		}
		if slhPathsAlias(certificatePath, input) {
			return errors.New("SLH certificate output aliases an input file")
		}
		if newKey && slhPathsAlias(keyPath, input) {
			return errors.New("SLH certificate output aliases an input file")
		}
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
	role := ctx.String("profile")
	if role == "" {
		role = profileLeaf
	}
	if ctx.Bool("bundle") && role != profileLeaf {
		return errors.New("--bundle requires the leaf profile")
	}
	if role == profileSelfSigned && !ctx.Bool("subtle") {
		return errors.New("self-signed leaf requires --subtle")
	}
	if ctx.IsSet("template") && ctx.IsSet("profile") {
		return errors.New("--template and --profile are mutually exclusive")
	}
	var issuerDER []byte
	var signer crypto.Signer
	if role == profileRootCA || role == profileSelfSigned {
		if ctx.String("ca") != "" || ctx.String("ca-key") != "" {
			return errors.New("self-signed SLH certificate cannot select --ca")
		}
	} else if role == profileLeaf || role == profileIntermediateCA {
		if ctx.String("ca") == "" || ctx.String("ca-key") == "" {
			return errors.New("SLH leaf or intermediate requires --ca and --ca-key")
		}
		issuerDER, err = readSLHOfflineIssuer(ctx.String("ca"), maxBytes)
		if err != nil {
			return err
		}
		signer, err = slhOfflineIssuerSigner(ctx.String("ca-kms"),
			ctx.String("ca-key"), ctx.String("ca-password-file"), maxBytes)
		if err != nil {
			return err
		}
	} else {
		return errors.New("unsupported SLH certificate profile")
	}
	subjectKey, key, err := slhOfflineSubjectKey(ctx, profile, maxBytes)
	if err != nil {
		return err
	}
	if key == nil && !ctx.Bool("skip-csr-signature") {
		return errors.New("flag '--skip-csr-signature' is required with a public key")
	}
	if key == nil && (role == profileRootCA || role == profileSelfSigned) {
		return errors.New("a self-signed SLH certificate requires a private subject key")
	}
	if signer == nil {
		signer = key
	}
	template, defaultValidity, err := slhOfflineTemplate(ctx, subject, role, maxBytes)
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
		notAfter = notBefore.Add(defaultValidity)
	}
	if notAfter.Before(notBefore) {
		return errors.New("SLH certificate validity is invalid")
	}
	template.NotBefore = notBefore
	template.NotAfter = notAfter
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	template.SerialNumber, err = rand.Int(rand.Reader, serialLimit)
	if err != nil || template.SerialNumber.Sign() == 0 {
		return errors.New("SLH certificate serial generation failed")
	}
	if key != nil && !ctx.Bool("skip-csr-signature") {
		if err := proveSLHOfflineSubject(template, key, subjectKey, limits); err != nil {
			return err
		}
	}
	var der []byte
	if role == profileSelfSigned {
		der, err = composite.CreateSLHSelfSignedLeaf(template,
			subjectKey, signer, limits)
	} else if _, ok := signer.Public().(*slhdsa.PublicKey); ok {
		der, err = composite.CreateSLHCertificateFromIssuer(template,
			issuerDER, subjectKey, signer, limits)
	} else {
		der, err = composite.CreateSLHSubjectCertificateFromIssuer(template,
			issuerDER, subjectKey, signer, limits)
	}
	if err != nil {
		return err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return errors.New("generated SLH certificate is invalid")
	}
	if _, err := slhdsa.ParseSPKI(parsed.RawSubjectPublicKeyInfo); err != nil {
		return errors.New("generated SLH certificate is invalid")
	}
	if existingKeyPath == "" {
		password, err := slhOfflinePassword(passwordPath, maxBytes)
		if err != nil {
			return err
		}
		defer clear(password)
		if len(password) == 0 {
			return errors.New("SLH key password is empty")
		}
		privateBlock, err := pemutil.Serialize(key, pemutil.WithPassword(password))
		if err != nil || privateBlock.Type != "ENCRYPTED PRIVATE KEY" {
			return errors.New("SLH private key encryption failed")
		}
		if err := fileutil.WriteFile(keyPath, pem.EncodeToMemory(privateBlock), 0o600); err != nil {
			return err
		}
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if ctx.Bool("bundle") {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: issuerDER,
		})...)
	}
	if err := fileutil.WriteFile(certificatePath, encoded, 0o600); err != nil {
		return err
	}
	ui.PrintSelected("Certificate", certificatePath)
	if existingKeyPath == "" {
		ui.PrintSelected("Private Key", keyPath)
	}
	return nil
}

func slhOfflinePassword(path string, maxBytes int64) ([]byte, error) {
	encoded, err := readSLHLimited(path, maxBytes)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimRightFunc(encoded, unicode.IsSpace)
	clear(encoded[len(trimmed):])
	return trimmed, nil
}

func slhOfflineSubjectKey(ctx *cli.Context, profile slhdsa.Profile,
	maxBytes int64,
) (*slhdsa.PublicKey, *slhdsa.PrivateKey, error) {
	path := ctx.String("key")
	if path == "" {
		key, err := slhdsa.GenerateKey(rand.Reader, profile)
		if err != nil {
			return nil, nil, err
		}
		return key.PublicKey(), key, nil
	}
	encoded, err := readSLHLimited(path, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	block, rest := pem.Decode(encoded)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 ||
		block.Type != "PUBLIC KEY" && block.Type != "ENCRYPTED PRIVATE KEY" {
		return nil, nil, errors.New("existing SLH key must be one public or encrypted PKCS#8 PEM block")
	}
	options := []pemutil.Options{pemutil.WithFilename(path)}
	if block.Type == "ENCRYPTED PRIVATE KEY" && ctx.String("password-file") != "" {
		password, err := slhOfflinePassword(ctx.String("password-file"), maxBytes)
		if err != nil {
			return nil, nil, err
		}
		defer clear(password)
		options = append(options, pemutil.WithPassword(password))
	}
	parsed, err := pemutil.Parse(encoded, options...)
	if err != nil {
		return nil, nil, err
	}
	switch value := parsed.(type) {
	case *slhdsa.PrivateKey:
		if value.PublicKey().Profile() != profile {
			return nil, nil, errors.New("existing SLH private key profile does not match --kty")
		}
		return value.PublicKey(), value, nil
	case *slhdsa.PublicKey:
		if value.Profile() != profile {
			return nil, nil, errors.New("existing SLH public key profile does not match --kty")
		}
		return value, nil, nil
	default:
		return nil, nil, errors.New("existing key is not SLH-DSA")
	}
}

func readSLHOfflineIssuer(path string, maxBytes int64) ([]byte, error) {
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	encoded, readErr := io.ReadAll(io.LimitReader(file, maxBytes+1))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	if int64(len(encoded)) > maxBytes {
		return nil, errors.New("SLH issuer exceeds --slh-max-bytes")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("SLH issuer must contain one certificate")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, errors.New("SLH issuer certificate is invalid")
	}
	return block.Bytes, nil
}

func slhOfflineTemplate(ctx *cli.Context, subject, role string,
	maxBytes int64,
) (*x509.Certificate, time.Duration, error) {
	var template string
	var validity time.Duration
	switch role {
	case profileLeaf:
		template = x509util.DefaultLeafTemplate
		validity = defaultLeafValidity
	case profileIntermediateCA:
		template = x509util.DefaultIntermediateTemplate
		validity = defaultIntermediateValidity
	case profileRootCA:
		template = x509util.DefaultRootTemplate
		validity = defaultRootValidity
	case profileSelfSigned:
		template = x509util.DefaultLeafTemplate
		validity = defaultSelfSignedValidity
	default:
		return nil, 0, errors.New("unsupported SLH profile role")
	}
	if source := ctx.String("template"); source != "" {
		encoded, err := readSLHLimited(source, maxBytes)
		if err != nil {
			return nil, 0, err
		}
		template = string(encoded)
	}
	sans := ctx.StringSlice("san")
	if len(sans) == 0 && (role == profileLeaf || role == profileSelfSigned) {
		sans = []string{subject}
	}
	data := x509util.CreateTemplateData(subject, sans)
	userData, err := flags.GetTemplateDataWithReader(ctx,
		func(path string) ([]byte, error) {
			return readSLHLimited(path, maxBytes)
		})
	if err != nil {
		return nil, 0, err
	}
	data.SetUserData(userData)
	base := &x509.Certificate{}
	certificate, err := x509util.NewCertificateFromX509(base,
		x509util.WithTemplate(template, data))
	if err != nil {
		return nil, 0, err
	}
	return certificate.GetCertificate(), validity, nil
}
