package ssh

import (
	"os"
	"strconv"

	"github.com/pkg/errors"
	"github.com/urfave/cli"
	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func rekeyCommand() cli.Command {
	return cli.Command{
		Name:   "rekey",
		Action: command.ActionFunc(rekeyAction),
		Usage:  "rekey a SSH certificate using the SSH CA",
		UsageText: `**bigfoot ssh rekey** <ssh-cert> <ssh-key> [**--out**=<file>]
[**--issuer**=<name>] [**--password-file**=<file>] [**--force**]
[**--offline**] [**--ca-config**=<file>] [**--ca-url**=<uri>] [**--root**=<file>]
[**--context**=<name>] [**--ssh-composite-certificate-limit**=<bytes>]`,
		Description: `**bigfoot ssh rekey** command generates a new SSH Certificate and key using
an existing SSH Certificate and key pair to authenticate and templatize the
request. It writes the new certificate to disk - either overwriting
<ssh-cert> or using new files when the **--out**=<file> flag is used.
For a composite SSH certificate, the new key retains the same composite
algorithm and must be stored with password encryption. The new password is
validated before contacting the CA. If --password-file is supplied, it opens
the existing key and encrypts the replacement with the same password.

## POSITIONAL ARGUMENTS

<ssh-cert>
:  The ssh certificate to renew.

<ssh-key>
:  The ssh certificate private key.

## EXAMPLES

Rekey an ssh certificate:
'''
$ bigfoot ssh rekey id_ecdsa-cert.pub id_ecdsa
'''

Rekey an ssh certificate creating id2_ecdsa, id2_ecdsa.pub, and id2_ecdsa-cert.pub:
'''
$ bigfoot ssh rekey --out id2_ecdsa id_ecdsa-cert.pub id_ecdsa
'''`,
		Flags: []cli.Flag{
			cli.StringFlag{
				Name:  "out",
				Usage: `The new key <file>. Defaults to overwriting the <ssh-key> positional argument.`,
			},
			flags.Provisioner,
			sshProvisionerPasswordFlag,
			sshPasswordFileFlag,
			sshCompositeCertificateLimitFlag,
			flags.NoPassword,
			flags.Insecure,
			flags.Force,
			flags.SSHPOPCert,
			flags.SSHPOPKey,
			flags.Offline,
			flags.CaConfig,
			flags.CaURL,
			flags.Root,
			flags.Context,
		},
	}
}

func rekeyAction(ctx *cli.Context) error {
	if err := errs.NumberOfArguments(ctx, 2); err != nil {
		return err
	}

	args := ctx.Args()
	certFile := args.Get(0)
	keyFile := args.Get(1)

	// SSH uses fixed suffixes for public keys and certificates
	var newPubFile, newCertFile, newKeyFile string
	if out := ctx.String("out"); out != "" {
		newPubFile = out + ".pub"
		newCertFile = out + "-cert.pub"
		newKeyFile = out
	} else {
		newPubFile = keyFile + ".pub"
		newCertFile = certFile
		newKeyFile = keyFile
	}

	// Extra flags
	passwordFile := ctx.String("password-file")
	noPassword := ctx.Bool("no-password")
	insecure := ctx.Bool("insecure")

	flow, err := cautils.NewCertificateFlow(ctx)
	if err != nil {
		return err
	}

	// Load the cert, because we need the serial number.
	certBytes, err := os.ReadFile(certFile)
	if err != nil {
		return errors.Wrapf(err, "error reading ssh certificate from %s", certFile)
	}
	sshpub, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
	if err != nil {
		return errors.Wrapf(err, "error parsing ssh public key from %s", certFile)
	}
	cert, ok := sshpub.(*ssh.Certificate)
	if !ok {
		return errors.New("error casting ssh public key to ssh certificate")
	}
	compositeAlgorithm := compositeSSHAlgorithm(cert.Key)
	if compositeAlgorithm != "" && noPassword {
		return errors.New("SSH composite private keys require password encryption")
	}
	var compositePassword []byte
	if compositeAlgorithm != "" {
		compositePassword, err = readCompositeRekeyPassword(passwordFile)
		if err != nil {
			return err
		}
		defer clearCompositePassword(compositePassword)
	}
	serial := strconv.FormatUint(cert.Serial, 10)

	ctx.Set("sshpop-cert", certFile)
	ctx.Set("sshpop-key", keyFile)
	token, err := flow.GenerateSSHToken(ctx, serial, cautils.SSHRekeyType, nil, provisioner.TimeDuration{}, provisioner.TimeDuration{})
	if err != nil {
		return err
	}

	caClient, err := flow.GetClient(ctx, token)
	if err != nil {
		return err
	}

	// Generate keypair
	pub, priv, err := generateSSHRekeyKeyPair(compositeAlgorithm)
	if err != nil {
		return err
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return errors.Wrap(err, "error creating public key")
	}

	resp, err := caClient.SSHRekey(&api.SSHRekeyRequest{
		OTT:       token,
		PublicKey: sshPub.Marshal(),
	})
	if err != nil {
		return err
	}

	// Private key (with password unless --no-password --insecure)
	opts := []pemutil.Options{
		pemutil.WithOpenSSH(true),
		pemutil.ToFile(newKeyFile, 0o600),
	}
	switch {
	case compositeAlgorithm != "":
		opts = append(opts, pemutil.WithPassword(compositePassword))
	case noPassword && insecure:
	case passwordFile != "":
		opts = append(opts, pemutil.WithPasswordFile(passwordFile))
	default:
		opts = append(opts, pemutil.WithPasswordPrompt("Please enter the password to encrypt the private key", func(s string) ([]byte, error) {
			return ui.PromptPassword(s, ui.WithValidateNotEmpty())
		}))
	}
	_, err = pemutil.Serialize(priv, opts...)
	if err != nil {
		return err
	}

	// Write public key
	if err := fileutil.WriteFile(newPubFile, marshalPublicKey(sshPub, cert.KeyId), 0o644); err != nil {
		return err
	}

	// Write certificate
	if err := fileutil.WriteFile(newCertFile, marshalPublicKey(resp.Certificate, cert.KeyId), 0o644); err != nil {
		return err
	}

	// Write renewed identity
	if len(resp.IdentityCertificate) > 0 {
		if err := identity.WriteIdentityCertificate(resp.IdentityCertificate); err != nil {
			return err
		}
	}

	ui.PrintSelected("Private Key", newKeyFile)
	ui.PrintSelected("Public Key", newPubFile)
	ui.PrintSelected("Certificate", newCertFile)

	return nil
}

func readCompositeRekeyPassword(passwordFile string) ([]byte, error) {
	var password []byte
	var err error
	if passwordFile != "" {
		password, err = utils.ReadPasswordFromFile(passwordFile)
	} else {
		password, err = ui.PromptPassword("Please enter the password to encrypt the private key", ui.WithValidateNotEmpty())
	}
	if err != nil {
		return nil, err
	}
	if len(password) == 0 {
		return nil, errors.New("SSH composite private keys require a non-empty encryption password")
	}
	return password, nil
}

func clearCompositePassword(password []byte) {
	clear(password[:cap(password)])
}

func compositeSSHAlgorithm(key ssh.PublicKey) string {
	if key == nil {
		return ""
	}
	switch key.Type() {
	case ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoMLDSA87P384:
		return key.Type()
	default:
		return ""
	}
}

func generateSSHRekeyKeyPair(compositeAlgorithm string) (any, any, error) {
	if compositeAlgorithm != "" {
		return generateSSHKeyPair("", "", 0, compositeAlgorithm)
	}
	return keyutil.GenerateDefaultKeyPair()
}
