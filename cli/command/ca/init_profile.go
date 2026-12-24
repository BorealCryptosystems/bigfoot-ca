package ca

import (
	"crypto"
	"crypto/x509"
	"errors"
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// initX509Profile validates an explicit CA algorithm before init reads keys,
// creates a context, or writes PKI files. The context profile is unrelated.
func initX509Profile(ctx *cli.Context) (string, error) {
	software := strings.EqualFold(ctx.String("kms"), "softkms")
	if software {
		if !capability.IsComposite(ctx.String("x509-profile")) {
			return "", errors.New("explicit softkms requires a composite issuing profile")
		}
		for _, option := range []string{"root", "key", "key-password-file", "kms-uri", "kms-root", "kms-intermediate", "kms-root-traditional", "kms-intermediate-traditional", "kms-ssh-host", "kms-ssh-user"} {
			if ctx.IsSet(option) {
				return "", errors.New("softkms generates its own encrypted pairs and does not accept --" + option)
			}
		}
	}
	if ctx.IsSet("root-x509-profile") {
		if !ctx.IsSet("x509-profile") || ctx.String("root-x509-profile") == "" {
			return "", errors.New("root-x509-profile requires explicit root and intermediate signing profiles")
		}
		if ctx.IsSet("root") != ctx.IsSet("key") {
			return "", errors.New("root import requires both --root and --key")
		}
		if ctx.String("kms") != "" && (!capability.IsComposite(ctx.String("x509-profile")) || !capability.IsComposite(ctx.String("root-x509-profile"))) {
			return "", errors.New("independent root and intermediate profiles are unavailable on the selected KMS")
		}
	}
	if !ctx.IsSet("x509-profile") {
		return "", nil
	}
	profile := ctx.String("x509-profile")
	if profile == "" {
		return "", errors.New("x509-profile cannot be empty")
	}
	provider := "softkms"
	if strings.EqualFold(ctx.String("kms"), "pkcs11") {
		provider = "pkcs11"
	}
	if ctx.IsSet("root-x509-profile") {
		if err := capability.CheckX509Profile(ctx.String("root-x509-profile"), provider); err != nil {
			return "", err
		}
	}
	if err := capability.CheckX509Profile(profile, provider); err != nil {
		return "", err
	}
	if !capability.IsMLDSA(profile) && !capability.IsComposite(profile) &&
		!capability.IsSLH(profile) && !ctx.IsSet("root-x509-profile") {
		return profile, nil
	}
	algorithm := "ML-DSA"
	if profile == "classic" {
		algorithm = "mixed"
	}
	if capability.IsComposite(profile) {
		algorithm = "composite"
	} else if capability.IsSLH(profile) {
		algorithm = "SLH-DSA"
	}
	if ctx.String("ra") != "" ||
		(ctx.String("kms") != "" && !software &&
			!((capability.IsMLDSA(profile) || capability.IsSLH(profile) ||
				capability.IsComposite(profile)) && provider == "pkcs11")) {
		return "", errors.New(algorithm + " CA initialization requires a supported standalone key manager")
	}
	if deployment := ctx.String("deployment-type"); deployment != "" &&
		!strings.EqualFold(deployment, "standalone") {
		return "", errors.New(algorithm + " CA initialization requires standalone deployment")
	}
	if ctx.Bool("no-db") || ctx.Bool("ssh") ||
		ctx.Bool("remote-management") || ctx.Bool("helm") {
		return "", errors.New(algorithm + " CA initialization does not support the selected options")
	}
	if ctx.String("deployment-type") == "" {
		if err := ctx.Set("deployment-type", "standalone"); err != nil {
			return "", err
		}
	}
	return profile, nil
}

func validateInitMLDSARoot(profile string, certificate *x509.Certificate, privateKey any) error {
	if !capability.IsMLDSA(profile) {
		if _, ok := certificate.PublicKey.(*mldsa.PublicKey); ok {
			return errors.New("an imported ML-DSA root requires a matching explicit x509-profile")
		}
		return nil
	}
	publicKey, ok := certificate.PublicKey.(*mldsa.PublicKey)
	if !ok || publicKey == nil || publicKey.Parameters().String() != profile ||
		certificate.SignatureAlgorithm.String() != profile {
		return errors.New("root certificate does not match the ML-DSA profile")
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok || keyutil.VerifyPair(certificate.PublicKey, signer) != nil {
		return errors.New("root certificate and private key do not match")
	}
	if !certificate.IsCA || certificate.KeyUsage&x509.KeyUsageCertSign == 0 ||
		certificate.KeyUsage&x509.KeyUsageCRLSign == 0 ||
		certificate.CheckSignatureFrom(certificate) != nil {
		return errors.New("ML-DSA root certificate is not a valid self-signed CA")
	}
	return nil
}
