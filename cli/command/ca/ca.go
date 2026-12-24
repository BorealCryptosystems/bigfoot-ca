package ca

import (
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/policy"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

// init creates and registers the ca command
func init() {
	cmd := cli.Command{
		Name:      "ca",
		Usage:     "initialize and manage a certificate authority",
		UsageText: "**bigfoot ca** <subcommand> [arguments] [global-flags] [subcommand-flags]",
		Description: `**bigfoot ca** command group provides facilities to initialize a certificate
authority, retrieve the root of trust, sign and renew certificates, and create
and manage provisioners.

## EXAMPLES

Create the configuration for a new certificate authority:
'''
$ bigfoot ca init
'''

Configure the ca-url and root in the environment:
'''
$ bigfoot ca bootstrap \
  --ca-url https://ca.example.com \
  --fingerprint 0d7d3834cf187726cf331c40a31aa7ef6b29ba4df601416c9788f6ee01058cf3
$ cat $BIGFOOTPATH/config/defaults.json
{
  "ca-url": "https://ca.example.com",
  "fingerprint": "0d7d3834cf187726cf331c40a31aa7ef6b29ba4df601416c9788f6ee01058cf3",
  "root": "/home/user/.bigfoot/certs/root_ca.crt"
}
'''

Download the root_ca.crt:
'''
$ bigfoot ca root root_ca.crt \
  --ca-url https://ca.example.com \
  --fingerprint 0d7d3834cf187726cf331c40a31aa7ef6b29ba4df601416c9788f6ee01058cf3
'''

Get the Health status of the CA:
'''
$ bigfoot ca health --ca-url https://ca.example.com --root /home/user/.bigfoot/certs/root_ca.crt
'''

Create a new certificate using a token:
'''
$ TOKEN=$(bigfoot ca token internal.example.com)
$ bigfoot ca certificate internal.example.com internal.crt internal.key \
  --token $TOKEN --ca-url https://ca.example.com --root root_ca.crt
'''

Renew a certificate (certificate must still be valid):
'''
$ bigfoot ca renew internal.crt internal.key \
  --ca-url https://ca.example.com --root root_ca.crt
'''`,
		Subcommands: cli.Commands{
			healthCommand(),
			initCommand(),
			bootstrapCommand(),
			tokenCommand(),
			certificateWithRecovery(),
			rekeyCertificateCommand(),
			renewCertificateCommand(),
			revokeCertificateCommand(),
			revocationCommand(),
			provisioner.Command(),
			signCertificateCommand(),
			rootCommand(),
			rootsCommand(),
			intermediatesCommand(),
			federationCommand(),
			acme.ManagementCommand(retrieveOrderCommand()),
			policy.Command(),
			admin.Command(),
		},
	}

	registerTransportFlags(cmd.Subcommands)
	command.Register(cmd)
}

// Attach credentials only to commands that contact the CA. Initial
// bootstrap has no trusted server yet and never sends a client identity.
func registerTransportFlags(commands cli.Commands) {
	for i := range commands {
		cmd := &commands[i]
		if len(cmd.Subcommands) != 0 {
			registerTransportFlags(cmd.Subcommands)
			continue
		}
		switch cmd.Name {
		case "init", "bootstrap", "health":
			continue
		}
		for _, flag := range cmd.Flags {
			if flag.GetName() == "ca-url" {
				cmd.Flags = append(cmd.Flags, cautils.TransportFlags()...)
				break
			}
		}
	}
}

// common flags used in several commands
var (
	acmeFlag = cli.StringFlag{
		Name: "acme",
		Usage: `ACME directory <url> to be used for requesting certificates via the ACME protocol.
Use this flag to define an ACME server other than Bigfoot CA. If this flag is
absent and an ACME provisioner has been selected then the '--ca-url' flag must be defined.`,
	}

	acmeContactFlag = cli.StringSliceFlag{
		Name: "contact",
		Usage: `The <email-address> used for contact as part of the ACME protocol. These contacts
may be used to warn of certificate expiration or other certificate lifetime events.
Use the '--contact' flag multiple times to configure multiple contacts.`,
	}
	acmeAccountAlgorithmFlag = cli.StringFlag{
		Name: "acme-account-algorithm",
		Usage: `Signature algorithm for a newly created ACME account: ES256 (default),
ML-DSA-44, ML-DSA-65 or ML-DSA-87. ML-DSA accounts require Go 1.27 or later.
The account key is distinct from the certificate key in the CSR.`,
		Value: "ES256",
	}
	acmeAccountFileFlag = cli.StringFlag{
		Name:  "acme-account-file",
		Usage: "Encrypted ACME account file for composite and SLH issuance or KEM operations. Created before the first order and reused thereafter.",
	}
	acmeAccountPasswordFileFlag = cli.StringFlag{
		Name:  "acme-account-password-file",
		Usage: "Separate password file for the encrypted ACME account credential. Prompts when omitted.",
	}

	acmeHTTPListenFlag = cli.StringFlag{
		Name: "http-listen",
		Usage: `Use a non-standard http <address>, behind a reverse proxy or load balancer, for
serving ACME challenges. The default address is :80, which requires super user
(sudo) privileges. This flag must be used in conjunction with the '--standalone'
flag.`,
		Value: ":80",
	}
	acmeChallengeFlag = cli.StringFlag{
		Name:  "acme-challenge",
		Value: "auto",
		Usage: "Select an offered ACME identity challenge: auto, http-01, dns-01 (manual TXT), or tls-alpn-01. Wildcards require DNS. IP addresses cannot use DNS.",
	}
	acmeTLSALPNListenFlag = cli.StringFlag{
		Name:  "tls-alpn-listen",
		Value: ":443",
		Usage: "Listen on this TCP address for TLS-ALPN-01 only. Forward external port 443 without terminating TLS.",
	}
	acmeStandaloneFlag = cli.BoolFlag{
		Name: "standalone",
		Usage: `Get a certificate using the ACME protocol and standalone mode for validation.
Standalone is a mode in which the bigfoot process runs a server that
responds to ACME challenge validation requests. Standalone is the default
mode for serving challenge validation requests.`,
	}

	acmeWebrootFlag = cli.StringFlag{
		Name: "webroot",
		Usage: `Specify a <file> to use as a 'web root' for validation in the ACME protocol.
Webroot is a mode in which the bigfoot process writes a challenge file to a
location being served by an existing fileserver in order to respond to ACME
challenge validation requests.`,
	}

	fingerprintFlag = cli.StringFlag{
		Name:  "fingerprint",
		Usage: "The <fingerprint> of the targeted root certificate.",
	}

	provisionerKidFlag = cli.StringFlag{
		Name:  "kid",
		Usage: "The provisioner <kid> to use.",
	}

	sshHostFlag = cli.BoolFlag{
		Name:  "host",
		Usage: `Create a host certificate instead of a user certificate.`,
	}
)

// BetaCommand enables access to beta APIs.
func BetaCommand() cli.Command {
	return cli.Command{
		Name:      "ca",
		Usage:     "commands that are made available for testing new features and APIs",
		UsageText: "**bigfoot beta ca** <subcommand> [arguments] [global-flags] [subcommand-flags]",
		Description: `**bigfoot beta ca** enables beta access to new bigfoot-ca APIs. These
commands may change, disappear, or be promoted to a different subcommand in the future.`,
		Subcommands: cli.Commands{
			acme.Command(),
		},
	}
}
