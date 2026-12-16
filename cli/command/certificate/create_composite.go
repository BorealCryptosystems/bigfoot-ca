package certificate

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

type compositeTemplateSigner struct {
	public *composite.PublicKey
}

func (signer compositeTemplateSigner) Public() crypto.PublicKey {
	return signer.public
}

func (compositeTemplateSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("composite template signer cannot sign")
}

func createCompositeCertificateRequest(ctx *cli.Context, subject, csrPath, keyPath string) error {
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	limits := utils.CompositeDERLimits(maxBytes)
	if compositeCSRPathAliasesKey(csrPath, keyPath) {
		return errors.New("composite CSR output cannot overwrite the private key")
	}
	name := ctx.String("kty")
	profile, err := composite.ProfileFromName(name)
	if err != nil {
		return err
	}
	if err := capability.CheckX509Profile(name, "softkms"); err != nil {
		return err
	}
	if !ctx.Bool("csr") || ctx.String("key") != "" || keyPath == "" ||
		ctx.Bool("no-password") || ctx.Bool("bundle") ||
		ctx.IsSet("ca") || ctx.IsSet("ca-key") ||
		ctx.IsSet("ca-password-file") || ctx.IsSet("not-before") ||
		ctx.IsSet("not-after") || ctx.IsSet("curve") ||
		ctx.IsSet("size") || ctx.Bool("skip-csr-signature") {
		return errors.New("composite certificate create requires --csr, a new encrypted local key, and no CA signing options")
	}
	if selected := ctx.String("profile"); selected != "" && selected != profileLeaf {
		return errors.New("composite CSR requires the leaf profile")
	}
	passwordPath := ctx.String("password-file")
	if passwordPath == "" {
		return errors.New("composite CSR requires --password-file")
	}
	password, err := utils.ReadPasswordFromFile(passwordPath)
	if err != nil {
		return err
	}
	defer clear(password)
	if len(password) == 0 {
		return localkey.ErrPassword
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
		encoded, err := utils.ReadFile(template)
		if err != nil {
			return err
		}
		template = string(encoded)
	}
	userData, err := flags.GetTemplateData(ctx)
	if err != nil {
		return err
	}
	spki, err := localkey.CreateEncrypted(keyPath, profile, password)
	if err != nil {
		return err
	}
	signer, err := localkey.OpenEncrypted(keyPath, profile, spki, password)
	if err != nil {
		return err
	}
	data := x509util.CreateTemplateData(subject, sans)
	data.SetUserData(userData)
	request, err := x509util.NewCertificateRequest(
		compositeTemplateSigner{public: signer.PublicKey()},
		x509util.WithTemplate(template, data),
	)
	if err != nil {
		return err
	}
	if request.SignatureAlgorithm != 0 {
		return errors.New("composite CSR template must not select a classical signature algorithm")
	}
	certificate := request.GetCertificate().GetCertificate()
	csrDER, err := signer.CreateCertificateRequest(&x509.CertificateRequest{
		Subject:         certificate.Subject,
		RawSubject:      certificate.RawSubject,
		DNSNames:        certificate.DNSNames,
		IPAddresses:     certificate.IPAddresses,
		EmailAddresses:  certificate.EmailAddresses,
		URIs:            certificate.URIs,
		ExtraExtensions: certificate.ExtraExtensions,
	}, limits)
	if err != nil {
		return err
	}
	parsed, err := composite.ParseCertificateRequest(csrDER, limits)
	if err != nil || parsed.Profile() != profile ||
		parsed.VerifySignature(parsed.SubjectPublicKey()) != nil {
		return errors.New("generated composite CSR is invalid")
	}
	if compositeCSRPathAliasesKey(csrPath, keyPath) {
		return errors.New("composite CSR output cannot overwrite the private key")
	}
	if err := fileutil.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE REQUEST", Bytes: csrDER,
	}), 0600); err != nil {
		return err
	}
	ui.PrintSelected("Certificate request", csrPath)
	ui.PrintSelected("Private Key", keyPath)
	return nil
}

func compositeCSRPathAliasesKey(csrPath, keyPath string) bool {
	csrAbsolute, csrErr := filepath.Abs(csrPath)
	keyAbsolute, keyErr := filepath.Abs(keyPath)
	if csrErr == nil && keyErr == nil {
		if runtime.GOOS == "windows" {
			if strings.EqualFold(csrAbsolute, keyAbsolute) {
				return true
			}
		} else if csrAbsolute == keyAbsolute {
			return true
		}
	}
	csrInfo, csrErr := os.Stat(csrPath)
	keyInfo, keyErr := os.Stat(keyPath)
	return csrErr == nil && keyErr == nil && os.SameFile(csrInfo, keyInfo)
}
