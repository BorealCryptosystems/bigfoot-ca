// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	clientca "github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/pki"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/token"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func selectSLHServiceRoot(ctx *cli.Context) error {
	if ctx.String("root") != "" {
		return nil
	}
	root := filepath.Join(step.Path(), "certs", "service_tls.crt")
	if _, err := os.Stat(root); err != nil {
		return errors.New("SLH CA requires --root with the trusted service TLS root")
	}
	return ctx.Set("root", root)
}

func slhSubjectProfile(name string) (slhdsa.Profile, error) {
	for _, profile := range slhdsa.Profiles() {
		if profile.String() == name {
			return profile, nil
		}
	}
	return slhdsa.Profile{}, slhdsa.ErrProfile
}

func issueSLHCertificate(ctx *cli.Context, authorization cautils.CertificateAuthorization,
	certPath, keyPath string,
) (retErr error) {
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	limits := utils.SLHDERLimits(maxBytes)
	if _, err := signingAnchor(ctx, maxBytes, limits, time.Now()); err != nil {
		return err
	}
	tokenMode := ctx.String("kms") != ""
	if tokenMode {
		if err := pki.ValidatePKCS11KMSURI(ctx.String("kms")); err != nil {
			return err
		}
		if err := pki.ValidatePKCS11KeyURI(keyPath); err != nil {
			return err
		}
		if certPath == keyPath {
			return errors.New("SLH certificate and token key URI must differ")
		}
	}
	if !tokenMode && slhLifecyclePathsAlias(certPath, keyPath) {
		return errors.New("SLH certificate and key paths must differ")
	}
	if err := newSignatureOutput(certPath); err != nil {
		return err
	}
	profile, err := slhSubjectProfile(ctx.String("kty"))
	if err != nil {
		return err
	}
	if ctx.String("curve") != "" || ctx.IsSet("size") ||
		ctx.Bool("no-password") || ctx.Bool("offline") {
		return errors.New("SLH certificate requires online signing without curve, size or offline options")
	}
	passwordPath := ctx.String("password-file")
	if !tokenMode && (passwordPath == "" || slhLifecyclePathsAlias(passwordPath, keyPath) ||
		slhLifecyclePathsAlias(passwordPath, certPath)) {
		return errors.New("SLH certificate requires a separate --password-file")
	}
	if tokenMode && passwordPath != "" {
		return errors.New("SLH PKCS #11 key uses the KMS PIN source, not --password-file")
	}
	var password []byte
	if !tokenMode {
		password, err = slhReadPassword(passwordPath, maxBytes)
		if err != nil {
			return err
		}
		defer clear(password)
		if len(password) == 0 {
			return errors.New("SLH key password is empty")
		}
	}
	notBefore, notAfter, err := flags.ParseTimeDuration(ctx)
	if err != nil {
		return err
	}
	templateData, err := slhOnlineTemplateData(ctx, maxBytes)
	if err != nil {
		return err
	}
	template, err := authorization.Template()
	if err != nil {
		return err
	}
	var key crypto.Signer
	var public *slhdsa.PublicKey
	var localKey *slhdsa.PrivateKey
	if tokenMode {
		manager, err := kms.New(context.Background(), kms.Options{
			Type: kmsapi.PKCS11,
			URI:  ctx.String("kms"),
		})
		if err != nil {
			return err
		}
		defer func() { retErr = errors.Join(retErr, manager.Close()) }()
		created, err := manager.CreateKey(&kmsapi.CreateKeyRequest{
			Name: keyPath, SignatureProfile: profile.String(),
		})
		if err != nil || created == nil {
			return errors.New("SLH PKCS #11 subject key creation failed; token state must be inspected")
		}
		public, _ = created.PublicKey.(*slhdsa.PublicKey)
		if public == nil || public.Profile() != profile {
			return errors.New("SLH PKCS #11 subject key has the wrong profile; token state must be inspected")
		}
		key, err = kms.CreateSignerForPublicKey(manager,
			&kmsapi.CreateSignerRequest{
				SigningKey: keyPath, SignatureProfile: profile.String(),
			}, public)
		if err != nil {
			return errors.New("SLH PKCS #11 subject signer does not match; token key may remain")
		}
	} else {
		localKey, err = slhdsa.GenerateKey(rand.Reader, profile)
		if err != nil {
			return err
		}
		key = localKey
		public = localKey.PublicKey()
	}
	csrDER, err := composite.CreateSLHCertificateRequest(template, key, limits)
	if err != nil {
		return err
	}
	request, err := composite.ParseSLHCertificateRequest(csrDER, limits)
	if err != nil || request.VerifySignature() != nil ||
		request.PublicKey().Profile() != profile {
		return errors.New("generated SLH CSR is invalid")
	}
	ott, err := authorization.Token(ctx, &x509.CertificateRequest{Raw: csrDER})
	if err != nil {
		return err
	}
	jwt, err := token.ParseInsecure(ott)
	if err != nil {
		return err
	}
	selected, group, err := flags.ParseIssuerSelection(ctx)
	if err != nil {
		return err
	}
	signRequest := &api.SignRequest{
		IssuerGeneration: selected,
		Population:       group,
		CsrPEM:           api.CertificateRequest{CertificateRequest: &x509.CertificateRequest{Raw: csrDER}},
		OTT:              ott, NotBefore: notBefore, NotAfter: notAfter,
		TemplateData: templateData,
	}
	caURL, err := flags.ParseCaURLIfExists(ctx)
	if err != nil {
		return err
	}
	if caURL == "" && len(jwt.Payload.Audience) != 0 {
		caURL = jwt.Payload.Audience[0]
	}
	if caURL == "" {
		return errors.New("SLH certificate requires --ca-url")
	}
	client, err := cautils.NewOnlineClient(ctx, caURL,
		clientca.WithRootFile(ctx.String("root")))
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	if localKey != nil {
		if _, err := stageSignatureKey(keyPath, localKey, password, maxBytes, false); err != nil {
			return err
		}
		ui.PrintSelected("Protected subject key", keyPath)
	}
	ui.PrintSelected("CA", caURL)
	response, err := client.SignSLHWithLimit(context.Background(), signRequest, maxBytes)
	if err != nil {
		return err
	}
	defer func() { retErr = cautils.ReportIssuanceResult(ctx.App.Writer, response, retErr) }()
	if err := validateSLHSignResponse(ctx, public, response); err != nil {
		return err
	}
	metadata, err := request.Metadata()
	if err != nil {
		return err
	}
	issued, err := composite.ParseMixedCertificate(response.ServerPEM.Raw, limits)
	if err != nil {
		return err
	}
	if err := validateRequestedIdentity(ctx, metadata, issued); err != nil {
		return err
	}
	var encoded []byte
	for _, certificate := range response.CertChainPEM {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: certificate.Raw,
		})...)
	}
	if err := installIssuedCertificate(certPath, encoded); err != nil {
		if tokenMode {
			return errors.New("SLH certificate output failed; token key may remain")
		}
		return err
	}
	ui.PrintSelected("Certificate", certPath)
	ui.PrintSelected("Private Key", keyPath)
	return nil
}

func slhOnlineTemplateData(ctx *cli.Context, maxBytes int64) (json.RawMessage, error) {
	data, err := flags.GetTemplateDataWithReader(ctx, func(path string) ([]byte, error) {
		return slhReadLimited(path, maxBytes)
	})
	if err != nil || len(data) == 0 {
		return nil, err
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	if int64(len(encoded)) > maxBytes {
		return nil, errors.New("SLH template data exceeds --slh-max-bytes")
	}
	return encoded, nil
}

func validateSLHSignResponse(ctx *cli.Context, public *slhdsa.PublicKey,
	response *api.SignResponse,
) error {
	if public == nil {
		return errors.New("SLH CA response has an invalid subject key")
	}
	spki, err := slhdsa.MarshalSPKI(public)
	if err != nil {
		return err
	}
	return validateSLHResponseSPKI(ctx, spki, response)
}

func validateSLHResponseSPKI(ctx *cli.Context, expectedSPKI []byte,
	response *api.SignResponse,
) error {
	return validateSLHResponseSPKIAt(ctx, expectedSPKI, response, time.Now())
}

func validateSLHResponseSPKIAt(ctx *cli.Context, expectedSPKI []byte,
	response *api.SignResponse, at time.Time,
) error {
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	_, err = verifiedNativeResponse(ctx, response, expectedSPKI, maxBytes, at)
	return err
}

func readSLHRootCertificate(path string, maxBytes int64) ([]byte, error) {
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.New("SLH CA root exceeds the configured input limit")
	}
	encoded, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(encoded)) > maxBytes {
		return nil, errors.New("SLH CA root exceeds the configured input limit")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("SLH CA root file %q must contain one certificate", path)
	}
	return block.Bytes, nil
}
