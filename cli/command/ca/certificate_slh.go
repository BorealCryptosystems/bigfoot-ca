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
	"strings"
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
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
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

func issueSLHCertificate(ctx *cli.Context, flow *cautils.CertificateFlow,
	ott, subject string, sans []string, certPath, keyPath string,
) (retErr error) {
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	limits := utils.SLHDERLimits(maxBytes)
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
	signRequest := &api.SignRequest{
		CsrPEM: api.CertificateRequest{CertificateRequest: &x509.CertificateRequest{Raw: csrDER}},
		OTT:    ott, NotBefore: notBefore, NotAfter: notAfter,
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
	client, err := clientca.NewClient(caURL,
		clientca.WithRootFile(ctx.String("root")))
	if err != nil {
		return err
	}
	ui.PrintSelected("CA", caURL)
	response, err := client.SignSLHWithLimit(context.Background(), signRequest, maxBytes)
	if err != nil {
		return err
	}
	if err := validateSLHSignResponse(ctx, public, response); err != nil {
		return err
	}
	if composite.HasRFC10073CertificateSignature(response.ServerPEM.Raw) {
		metadata, err := request.Metadata()
		if err != nil {
			return err
		}
		issued, err := composite.ParseMixedCertificate(response.ServerPEM.Raw, limits)
		if err != nil {
			return err
		}
		if err := validateCompositeCSRIdentity(metadata, issued); err != nil {
			return err
		}
	}
	if localKey != nil {
		block, err := pemutil.Serialize(localKey, pemutil.WithPassword(password))
		if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
			return errors.New("SLH private key encryption failed")
		}
		if err := fileutil.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
			return err
		}
	}
	var encoded []byte
	for _, certificate := range response.CertChainPEM {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: certificate.Raw,
		})...)
	}
	if err := fileutil.WriteFile(certPath, encoded, 0o600); err != nil {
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
	limits := utils.SLHDERLimits(maxBytes)
	if response == nil || len(response.CertChainPEM) < 2 ||
		len(response.CertChainPEM) > maxCompositeCLIChainCertificates {
		return errors.New("SLH CA response has an invalid chain length")
	}
	if response.ServerPEM.Certificate == nil || response.CaPEM.Certificate == nil {
		return errors.New("missing certificate or issuer")
	}
	for _, cert := range response.CertChainPEM {
		if cert.Certificate == nil || len(cert.Raw) == 0 {
			return errors.New("missing chain entry")
		}
	}
	leafDER := response.CertChainPEM[0].Raw
	issuerDER := response.CertChainPEM[1].Raw
	if !bytes.Equal(response.ServerPEM.Raw, leafDER) ||
		!bytes.Equal(response.CaPEM.Raw, issuerDER) {
		return errors.New("SLH CA response contains inconsistent certificate fields")
	}
	if composite.HasRFC10073CertificateSignature(leafDER) {
		_, err := verifiedNativeResponse(ctx, response, expectedSPKI, maxBytes, at)
		return err
	}
	leaf, slhErr := composite.ParseSLHCertificate(leafDER, limits)
	var actualSPKI []byte
	if slhErr == nil {
		actualSPKI = leaf.SubjectPublicKeyInfoDER()
	} else {
		classic, parseErr := x509.ParseCertificate(leafDER)
		if parseErr != nil || classic.PublicKey == nil ||
			classic.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
			return errors.New("SLH CA response has an invalid subject key")
		}
		actualSPKI = classic.RawSubjectPublicKeyInfo
	}
	if len(expectedSPKI) == 0 {
		return errors.New("SLH CA response has an invalid subject key")
	}
	if !bytes.Equal(actualSPKI, expectedSPKI) {
		return errors.New("SLH CA response subject key does not match the request")
	}
	rootPath := ctx.String("ca-root")
	if rootPath == "" {
		rootPath = pki.GetRootCAPath()
	}
	rootDER, err := readSLHRootCertificate(rootPath, maxBytes)
	if err != nil {
		return err
	}
	path := make([][]byte, 0, len(response.CertChainPEM))
	for i := len(response.CertChainPEM) - 1; i >= 0; i-- {
		der := response.CertChainPEM[i].Raw
		if i == len(response.CertChainPEM)-1 && bytes.Equal(der, rootDER) {
			continue
		}
		path = append(path, der)
	}
	var roots *x509.CertPool
	var intermediates *x509.CertPool
	var classicLeaf *x509.Certificate
	if slhErr != nil {
		root, parseErr := x509.ParseCertificate(rootDER)
		if parseErr != nil || root.PublicKey == nil {
			return errors.New("SLH CA response has an invalid trust root")
		}
		roots = x509.NewCertPool()
		roots.AddCert(root)
		intermediates = x509.NewCertPool()
		for _, item := range response.CertChainPEM[1:] {
			if bytes.Equal(item.Raw, rootDER) {
				continue
			}
			parsed, err := x509.ParseCertificate(item.Raw)
			if err != nil || parsed.PublicKey == nil {
				return errors.New("SLH CA response has an invalid issuer chain")
			}
			intermediates.AddCert(parsed)
		}
		classicLeaf, err = x509.ParseCertificate(leafDER)
		if err != nil {
			return errors.New("SLH CA response has an invalid certificate")
		}
	}
	for _, purpose := range []x509.ExtKeyUsage{
		x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth,
		x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageEmailProtection,
		x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageOCSPSigning,
	} {
		if slhErr == nil {
			options := composite.ChainOptions{
				Time: at, Purpose: purpose, DERLimits: limits,
				MaxCertificates: len(path) + 1, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}
			if _, err := composite.VerifySLHChainWithoutRevocation(
				rootDER, path, options); err == nil {
				return nil
			}
		} else if verified, err := classicLeaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates,
			CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{purpose},
		}); err == nil {
			for _, chain := range verified {
				if len(chain) < len(response.CertChainPEM) ||
					len(chain) > len(response.CertChainPEM)+1 {
					continue
				}
				matched := true
				for index, item := range response.CertChainPEM {
					if !bytes.Equal(chain[index].Raw, item.Raw) {
						matched = false
						break
					}
				}
				if matched {
					return nil
				}
			}
		}
	}
	return errors.New("SLH CA response has an invalid certification path")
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
