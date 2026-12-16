package otp

import (
	"github.com/urfave/cli"
)

// Command returns the cli.Command for jwt and related subcommands.
func Command() cli.Command {
	return cli.Command{
		Name:      "otp",
		Usage:     "generate and verify one-time passwords",
		UsageText: "bigfoot crypto otp <subcommand> [arguments] [global-flags] [subcommand-flags]",
		Description: `**bigfoot crypto otp** command group implements TOTP and HOTP one-time passwords
(mention RFCs)

## EXAMPLES

Generate a new TOTP token and it's QR Code to scan:
'''
$ bigfoot crypto otp generate --issuer example.com --account name@example.com -qr example.png \> example.totp

$ cat example.totp
55RU6WTUISKKGEYVNSSI7H6FTJWJ4IPP
'''

Scan the QR Code using Google Authenticator, Authy or a similar software and
use it to verify the TOTP token:
'''
$ bigfoot crypto otp verify --secret example.totp
Enter Passcode: 614318
ok
'''`,
		Subcommands: cli.Commands{
			generateCommand(),
			verifyCommand(),
		},
	}
}
