// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func slhRekey(ctx *cli.Context, certPath, keyPath string) error {
	maxBytes, err := utils.SLHMaxBytes(ctx)
	if err != nil {
		return err
	}
	afterRekey, err := slhAfterLifecycle(ctx, maxBytes)
	if err != nil {
		return err
	}
	if ctx.Bool("daemon") {
		return slhRekeyDaemon(ctx, certPath, keyPath, maxBytes, afterRekey)
	}
	if ctx.IsSet("rekey-period") {
		return errors.New("--rekey-period requires --daemon")
	}
	return slhRekeyOnce(ctx, certPath, keyPath, maxBytes, afterRekey)
}

func slhRekeyOnce(ctx *cli.Context, certPath, keyPath string, maxBytes int64,
	afterRekey func() error,
) error {
	var err error
	outCert := ctx.String("out-cert")
	if outCert == "" {
		outCert = certPath
	}
	outKey := ctx.String("out-key")
	if outKey == "" {
		outKey = keyPath
	}
	givenPrivate := ctx.String("private-key")
	if (ctx.String("kms") != "" || slhLifecycleKMSURI(keyPath)) &&
		givenPrivate == "" {
		return errors.New("KMS rekey requires --private-key")
	}
	if givenPrivate != "" && ctx.IsSet("out-key") {
		return errors.New("--out-key would create a persistent copy of --private-key")
	}
	if givenPrivate != "" && slhLifecyclePathsAlias(outCert, givenPrivate) {
		return errors.New("SLH certificate output aliases the supplied private key")
	}
	if slhLifecyclePathsAlias(outCert, outKey) ||
		slhLifecyclePathsAlias(outCert, keyPath) ||
		slhLifecyclePathsAlias(outKey, certPath) {
		return errors.New("SLH rekey output paths alias certificate or key")
	}
	chain, leaf, selected, err := slhLifecycleInput(certPath, maxBytes)
	if err != nil {
		return err
	}
	if !selected || len(chain) < 2 {
		return errors.New("SLH certificate bundle is unavailable")
	}
	oldSigner, password, err := slhLifecycleSigner(ctx, keyPath, leaf, maxBytes)
	if err != nil {
		return err
	}
	defer clear(password)
	oldMetadata, err := leaf.Metadata()
	if err != nil {
		return err
	}
	mixed := composite.HasRFC10073CertificateSignature(oldMetadata.Raw)
	if mixed {
		if ctx.Bool("offline") || ctx.Bool("daemon") || newSignatureOutput(outCert) != nil ||
			givenPrivate == "" && newSignatureOutput(outKey) != nil {
			return errors.New("mixed rekey requires an online request and new certificate and key output paths")
		}
	} else if (sameCompositePath(outCert, certPath) || sameCompositePath(outKey, keyPath)) && !ctx.Bool("force") {
		confirmed, err := ui.PromptYesNo("Would you like to overwrite the certificate and key")
		if err != nil || !confirmed {
			return errors.New("SLH certificate and key were not overwritten")
		}
	}
	if oldMetadata.NotAfter.Before(time.Now()) {
		return errors.New("cannot rekey an expired certificate")
	}
	withinWindow, err := slhLifecycleWithinWindow(ctx, oldMetadata.NotBefore,
		oldMetadata.NotAfter, "rekeyed")
	if err != nil {
		return err
	}
	if !withinWindow {
		return nil
	}
	if err := validateSLHResponseSPKI(ctx, leaf.SubjectPublicKeyInfoDER(),
		compositeAPIResponse(chain)); err != nil {
		return err
	}
	oldPublic, isSLHSubject := oldSigner.Public().(*slhdsa.PublicKey)
	sameSLHProfile := isSLHSubject &&
		(!ctx.IsSet("kty") || ctx.String("kty") == oldPublic.Profile().String())
	if isSLHSubject {
		if !sameSLHProfile {
			for _, candidate := range slhdsa.Profiles() {
				if candidate.String() == ctx.String("kty") {
					return errors.New("SLH rekey profile must match the existing subject")
				}
			}
		}
		if sameSLHProfile && (ctx.IsSet("curve") || ctx.IsSet("size")) {
			return errors.New("SLH rekey does not accept curve or size")
		}
	}
	if (isSLHSubject || mixed) && givenPrivate == "" && len(password) == 0 {
		return errors.New("SLH rekey requires --password-file for a new local key")
	}
	var newKey crypto.Signer
	if givenPrivate != "" {
		newKey, err = slhExistingRekeySigner(ctx, givenPrivate, maxBytes,
			slhLifecycleKMSURI(keyPath))
	} else if sameSLHProfile {
		newKey, err = slhdsa.GenerateKey(rand.Reader, oldPublic.Profile())
	} else {
		keyType, curve, size, detailErr := utils.GetKeyDetailsFromCLI(ctx,
			false, "kty", "curve", "size")
		if detailErr != nil {
			return detailErr
		}
		if mldsaType, typeErr := selectRekeyMLDSAKeyType(ctx,
			oldMetadata); typeErr != nil {
			return typeErr
		} else if mldsaType != "" {
			keyType = mldsaType
		}
		if mixed && !ctx.IsSet("kty") && !ctx.IsSet("curve") && !ctx.IsSet("size") {
			switch old := oldSigner.Public().(type) {
			case ed25519.PublicKey:
				keyType, curve, size = "OKP", "Ed25519", 0
			case *ecdsa.PublicKey:
				keyType, curve, size = "EC", old.Curve.Params().Name, 0
			case *rsa.PublicKey:
				keyType, curve, size = "RSA", "", old.N.BitLen()
			}
		}
		newKey, err = keyutil.GenerateSigner(keyType, curve, size)
	}
	if err != nil {
		return err
	}
	if newKey == nil || newKey.Public() == nil {
		return errors.New("new rekey signer has no public key")
	}
	if err := validateRekeyMLDSASigner(oldMetadata, newKey); err != nil {
		return err
	}
	newPublic, isNewSLH := newKey.Public().(*slhdsa.PublicKey)
	if isSLHSubject && isNewSLH && newPublic.Profile() != oldPublic.Profile() {
		return errors.New("new SLH rekey signer has a different profile")
	}
	csrTemplate := &x509.CertificateRequest{
		Subject: oldMetadata.Subject, RawSubject: oldMetadata.RawSubject,
		DNSNames: oldMetadata.DNSNames, IPAddresses: oldMetadata.IPAddresses,
		EmailAddresses: oldMetadata.EmailAddresses, URIs: oldMetadata.URIs,
	}
	var csrDER []byte
	if isNewSLH {
		csrDER, err = composite.CreateSLHCertificateRequest(csrTemplate,
			newKey, utils.SLHDERLimits(maxBytes))
	} else {
		csrDER, err = x509.CreateCertificateRequest(rand.Reader, csrTemplate, newKey)
	}
	if err != nil {
		return err
	}
	if int64(len(csrDER)) > maxBytes {
		return errors.New("new rekey CSR exceeds --slh-max-bytes")
	}
	if isNewSLH {
		parsed, parseErr := composite.ParseSLHCertificateRequest(csrDER,
			utils.SLHDERLimits(maxBytes))
		if parseErr != nil || parsed.VerifySignature() != nil ||
			!parsed.PublicKey().Equal(newPublic) {
			return errors.New("new SLH CSR is invalid")
		}
	} else {
		parsed, parseErr := x509.ParseCertificateRequest(csrDER)
		if parseErr != nil || parsed.CheckSignature() != nil {
			return errors.New("new classical CSR is invalid")
		}
	}
	var caURL string
	var offline *cautils.OfflineCA
	if ctx.Bool("offline") {
		offline, err = compositeOfflineClient(ctx)
	} else if err = selectSLHServiceRoot(ctx); err == nil {
		caURL, err = compositeCAURL(ctx)
	}
	if err != nil {
		return err
	}
	if mixed {
		previous, err := provisioner.SignatureSubjectName(oldSigner.Public())
		if err != nil {
			return err
		}
		next, err := provisioner.SignatureSubjectName(newKey.Public())
		if err != nil || previous != next {
			return errors.New("mixed rekey must preserve the subject profile")
		}
		// An unavailable response must not destroy the only copy of the
		// replacement key. Reopen the encrypted output before the POST.
		if givenPrivate == "" {
			if err := protectNativeSubjectKey(ctx, outKey, newKey); err != nil {
				return err
			}
			reopened, err := slhExistingRekeySigner(ctx, outKey, maxBytes, false)
			if err != nil {
				return err
			}
			public, ok := newKey.Public().(interface{ Equal(crypto.PublicKey) bool })
			if !ok || !public.Equal(reopened.Public()) {
				return errors.New("encrypted replacement key check failed")
			}
		}
	}
	var response *api.SignResponse
	if offline != nil {
		response, err = offline.RenewSLH(chain, oldSigner,
			csrDER, utils.SLHDERLimits(maxBytes))
	} else {
		response, err = slhRekeyV1(ctx, caURL, chain, oldSigner,
			csrDER, maxBytes)
	}
	if err != nil {
		return err
	}
	var newSPKI []byte
	if isNewSLH {
		newSPKI, err = slhdsa.MarshalSPKI(newPublic)
	} else {
		newSPKI, err = x509.MarshalPKIXPublicKey(newKey.Public())
	}
	if err != nil {
		return err
	}
	if err := validateSLHResponseSPKI(ctx, newSPKI, response); err != nil {
		return err
	}
	if err := checkMixedRenewalIdentity(oldMetadata, response); err != nil {
		return err
	}
	newMetadata, err := x509.ParseCertificate(response.CertChainPEM[0].Raw)
	if err != nil || !bytes.Equal(newMetadata.RawSubject, oldMetadata.RawSubject) ||
		!equalStrings(newMetadata.DNSNames, oldMetadata.DNSNames) ||
		!equalStrings(newMetadata.EmailAddresses, oldMetadata.EmailAddresses) ||
		!equalIPs(newMetadata.IPAddresses, oldMetadata.IPAddresses) ||
		!equalURIs(newMetadata.URIs, oldMetadata.URIs) {
		return errors.New("SLH rekey response changed certificate identity")
	}
	if mixed {
		if givenPrivate != "" {
			outKey = outCert
		}
		if err := installCompositeRekey(outCert, outKey, compositeBundle(response.CertChainPEM)); err != nil {
			return err
		}
		ui.PrintSelected("Certificate", outCert)
		return afterRekey()
	}
	if givenPrivate == "" {
		block, err := pemutil.Serialize(newKey, pemutil.WithPassword(password))
		if err != nil || block == nil ||
			block.Type != "ENCRYPTED PRIVATE KEY" &&
				!x509.IsEncryptedPEMBlock(block) {
			return errors.New("SLH rekey encryption failed")
		}
		if err := fileutil.WriteFile(outKey, pem.EncodeToMemory(block), 0600); err != nil {
			return err
		}
	}
	if err := compositeOutputForce(outCert, response.CertChainPEM); err != nil {
		return err
	}
	if givenPrivate == "" {
		ui.Printf("Your certificate and key have been saved in %s and %s.\n",
			outCert, outKey)
	} else {
		ui.Printf("Your certificate has been saved in %s.\n", outCert)
	}
	return afterRekey()
}
