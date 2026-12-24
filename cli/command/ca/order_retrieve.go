package ca

import (
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func retrieveOrderCommand() cli.Command {
	cmd := cli.Command{
		Name:      "retrieve",
		Usage:     "verify and install an existing order without new issuance",
		UsageText: "bigfoot ca acme order retrieve <subject> <certificate> <key> --order-file file --acme url --acme-account-file file --root file --ca-root file",
		Action:    command.ActionFunc(retrieveOrderAction),
	}
	for _, flag := range certificateCommand().Flags {
		name, _, _ := strings.Cut(flag.GetName(), ",")
		switch name {
		case "expected-eku", "order-file", "previous-certificate", "order-json", "acme", "root", "ca-root", "acme-account-file", "acme-account-password-file", "password-file", "san", "provisioner", "kty", "context":
			cmd.Flags = append(cmd.Flags, flag)
		}
	}
	cmd.Flags = append(cmd.Flags, cautils.TransportFlags()...)
	return cmd
}
