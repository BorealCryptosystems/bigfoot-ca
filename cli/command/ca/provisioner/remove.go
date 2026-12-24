package provisioner

import (
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
)

func removeCommand() cli.Command {
	return cli.Command{
		Name:   "remove",
		Action: cli.ActionFunc(removeAction),
		Usage:  "remove a provisioner from the CA configuration",
		UsageText: `**bigfoot ca provisioner remove** <name>
[**--admin-cert**=<file>] [**--admin-key**=<file>] [**--admin-subject**=<subject>]
[**--admin-provisioner**=<name>] [**--admin-password-file**=<file>]
[**--ca-url**=<uri>] [**--root**=<file>] [**--context**=<name>] [**--ca-config**=<file>]`,
		Flags: []cli.Flag{
			flags.AdminCert,
			flags.AdminKey,
			flags.AdminSubject,
			flags.AdminProvisioner,
			flags.AdminPasswordFile,
			flags.CaURL,
			flags.Root,
			flags.Context,
			offlineConfigFlag(),
		},
		Description: `**bigfoot ca provisioner remove** removes a provisioner from the CA configuration.

## EXAMPLES

Remove provisioner by name:
'''
$ bigfoot ca provisioner remove acme
'''

Remove provisioner from a ca.json that is not in the default location:
'''
$ bigfoot ca provisioner remove acme --ca-config /path/to/ca.json
'''`,
	}
}

func removeAction(ctx *cli.Context) (err error) {
	if err := errs.NumberOfArguments(ctx, 1); err != nil {
		return err
	}

	args := ctx.Args()
	name := args.Get(0)

	requestCtx, stop := cautils.AdminCommandContext()
	defer stop()
	client, err := newCRUDClient(requestCtx, ctx, ctx.String("ca-config"))
	if err != nil {
		return err
	}

	options := []ca.ProvisionerOption{ca.WithProvisionerName(name)}
	p, err := client.GetProvisioner(options...)
	if err != nil {
		return err
	}
	if revision := admin.ProfileRevision(p); revision != "" {
		options = append(options, ca.WithProvisionerRevision(revision))
	}
	return client.RemoveProvisioner(options...)
}
