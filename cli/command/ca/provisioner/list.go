package provisioner

import (
	"encoding/json"
	"fmt"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
)

func listCommand() cli.Command {
	return cli.Command{
		Name:   "list",
		Action: cli.ActionFunc(listAction),
		Usage:  "list provisioners configured in the CA",
		UsageText: `**bigfoot ca provisioner list**
[**--ca-url**=<uri>] [**--root**=<file>] [**--context**=<name>]`,
		Flags: []cli.Flag{
			offlineConfigFlag(),
			cli.BoolFlag{Name: "admin", Usage: "Read profile policy metadata from the authenticated admin API."},
			flags.AdminCert,
			flags.AdminKey,
			flags.AdminSubject,
			flags.AdminProvisioner,
			flags.AdminPasswordFile,
			flags.CaURL,
			flags.Root,
			flags.Context,
		},
		Description: `**bigfoot ca provisioner list** lists the provisioners configured
in the CA.

## EXAMPLES

Prints a JSON list with active provisioners:
'''
$ bigfoot ca provisioner list
'''`,
	}
}

func listAction(ctx *cli.Context) error {
	if err := errs.NumberOfArguments(ctx, 0); err != nil {
		return err
	}

	if ctx.IsSet("ca-config") {
		if ctx.Bool("admin") {
			return errors.New("choose local file or online listing")
		}
		client, err := openConfigClient(ctx.String("ca-config"))
		if err != nil {
			return err
		}
		return printProfileList(client.GetProvisioners())
	}
	if ctx.Bool("admin") {
		requestCtx, stop := cautils.AdminCommandContext()
		defer stop()
		client, err := cautils.NewAdminClient(ctx)
		if err != nil {
			return err
		}
		return printProfileList(client.GetProvisionersWithContext(requestCtx))
	}
	root := ctx.String("root")
	caURL, err := flags.ParseCaURL(ctx)
	if err != nil {
		return err
	}

	provisioners, err := cautils.OnlineProvisioners(ctx, caURL, root)
	if err != nil {
		return errors.Wrap(err, "error getting the provisioners")
	}

	b, err := json.MarshalIndent(provisioners, "", "   ")
	if err != nil {
		return errors.Wrap(err, "error marshaling provisioners")
	}

	fmt.Println(string(b))
	return nil
}

// Never render local secrets, templates, webhook credentials or JWK material.
func printProfileList(list provisioner.List, err error) error {
	if err != nil {
		return err
	}
	type item struct {
		DisableRenewal  *bool                        `json:"disableRenewal,omitempty"`
		Name            string                       `json:"name"`
		Type            string                       `json:"type"`
		Revision        string                       `json:"revision,omitempty"`
		KEMPolicy       *provisioner.KEMPolicy       `json:"kemPolicy,omitempty"`
		KEMEnrollment   *provisioner.KEMEnrollment   `json:"kemEnrollment,omitempty"`
		SignaturePolicy *provisioner.SignaturePolicy `json:"signaturePolicy,omitempty"`
		PublicDNSOnly   bool                         `json:"publicDNSOnly,omitempty"`
	}
	result := make([]item, 0, len(list))
	for _, p := range list {
		row := item{Name: p.GetName(), Type: p.GetType().String(), DisableRenewal: provisioner.RenewalOverride(p)}
		row.SignaturePolicy, row.Revision, _ = provisioner.SignedSubjectSettings(p)
		if v, ok := p.(*provisioner.ACME); ok {
			row.KEMPolicy = v.KEMPolicy
			row.KEMEnrollment = v.KEMEnrollment
			row.PublicDNSOnly = v.PublicDNSOnly
		}
		result = append(result, row)
	}
	data, err := json.MarshalIndent(result, "", "   ")
	if err != nil {
		return err
	}
	_, err = fmt.Println(string(data))
	return err
}
