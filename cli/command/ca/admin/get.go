package admin

import (
	"fmt"
	"os"

	"github.com/urfave/cli"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func getCommand() cli.Command {
	return cli.Command{
		Name:      "get",
		Usage:     "read one administrator by ID as JSON",
		UsageText: "bigfoot ca admin get <id> [--admin-cert file --admin-key file] [--ca-url uri --root file]",
		Flags: []cli.Flag{
			flags.AdminCert, flags.AdminKey, flags.AdminSubject, flags.AdminProvisioner,
			flags.AdminPasswordFile, flags.CaURL, flags.Root, flags.Context,
		},
		Action: cli.ActionFunc(getAction),
	}
}

func getAction(ctx *cli.Context) error {
	if err := errs.NumberOfArguments(ctx, 1); err != nil {
		return err
	}
	client, err := cautils.NewAdminClient(ctx)
	requestCtx, stop := cautils.AdminCommandContext()
	defer stop()
	if err != nil {
		return err
	}
	record, err := client.GetAdminWithContext(requestCtx, ctx.Args().First())
	if err != nil {
		return err
	}
	data, err := protojson.Marshal(record)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, string(data))
	return err
}
