package key

import (
	"bytes"
	"encoding/pem"
	"os"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
)

func publicCommand() cli.Command {
	return cli.Command{
		Name:   "public",
		Action: command.ActionFunc(publicAction),
		Usage:  `print the public key from a private key or certificate`,
		UsageText: `**bigfoot crypto key public** <key-file> [**--out**=<file>]
[**--password-file**=<file>]`,
		Description: `**bigfoot crypto key public** outputs the public key, in PEM format, corresponding to
the input <file>.

## POSITIONAL ARGUMENTS

<key-file>
:  Path to a private key.

## EXAMPLES

Print the corresponding public key:
'''
$ bigfoot crypto key public priv.pem
'''

Print the public key of an x509 certificate:
'''
$ bigfoot crypto key public foo.crt
'''

Write the corresponding public key to a file:
'''
$ bigfoot crypto key public --out pub.pem key.pem
'''`,
		Flags: []cli.Flag{
			cli.StringFlag{
				Name:  "out",
				Usage: "The <file> to write the public key.",
			},
			flags.PasswordFile,
			flags.Force,
		},
	}
}

func publicAction(ctx *cli.Context) error {
	if err := errs.MinMaxNumberOfArguments(ctx, 0, 1); err != nil {
		return err
	}

	var name string
	switch ctx.NArg() {
	case 0:
		name = "-"
	case 1:
		name = ctx.Args().First()
	default:
		return errs.TooManyArguments(ctx)
	}

	b, err := utils.ReadFile(name)
	if err != nil {
		return err
	}

	var k any
	if bytes.HasPrefix(b, []byte("-----BEGIN ")) {
		k, err = parseLocalPEM(ctx, name, b, true)
	} else {
		k, err = parseLocalDER(ctx, name, b)
	}
	if err != nil {
		return err
	}
	defer destroyLocal(k)
	pub, err := publicFromLocal(k)
	if err != nil {
		return err
	}

	block, err := pemutil.Serialize(pub)
	if err != nil {
		return err
	}

	if out := ctx.String("out"); out != "" {
		if _, handled, e := profileSPKI(pub); handled {
			if e != nil {
				return e
			}
			return writeExclusive(out, pem.EncodeToMemory(block))
		}
		if err := fileutil.WriteFile(out, pem.EncodeToMemory(block), 0o600); err != nil {
			return err
		}
		ui.Printf("The public key has been saved in %s.\n", out)
		return nil
	}
	os.Stdout.Write(pem.EncodeToMemory(block))
	return nil
}
