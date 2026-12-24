package acme

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/urfave/cli"

	protocol "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// ManagementCommand adds owner operations to the stable command only.
// The recovery action is shared with ca certificate, including its checks.
func ManagementCommand(retrieve cli.Command) cli.Command {
	cmd := Command()
	cmd.Subcommands = append(cmd.Subcommands,
		popDiagnosticCommand(),
		cli.Command{Name: "account", Usage: "manage an existing encrypted ACME account", Subcommands: cli.Commands{
			managed("show", "read account status and contacts", "account", 0),
			managed("update", "replace all contacts or explicitly clear them", "account", 0,
				cli.StringSliceFlag{Name: "contact", Usage: "Contact URI, repeat for each value"},
				cli.BoolFlag{Name: "clear-contacts", Usage: "Remove all contact URIs"}),
			managed("rotate-key", "stage a new encrypted credential and confirm the rollover", "account", 0,
				cli.StringFlag{Name: "new-account-file", Usage: "Unused output path for the new encrypted account"},
				cli.StringFlag{Name: "acme-account-algorithm", Value: "ES256", Usage: "New account signature algorithm"}),
			managed("deactivate", "deactivate the selected account", "account", 0),
		}},
		cli.Command{Name: "order", Usage: "inspect and recover ACME orders", Subcommands: cli.Commands{
			managed("list", "read all pages of the account orders resource", "order", 0),
			managed("show", "read the order referenced by --order-file", "order", 0,
				cli.StringFlag{Name: "order-file", Usage: "Private order reference file"}),
			retrieve,
		}},
		cli.Command{Name: "authorization", Usage: "inspect or deactivate an ACME authorization by URL", Subcommands: cli.Commands{
			managed("show", "read one authorization", "authorization", 0, authorizationFileFlag()),
			managed("deactivate", "deactivate one authorization", "authorization", 0, authorizationFileFlag()),
		}},
		cli.Command{Name: "renewal-info", Usage: "read the renewal window for an unexpired certificate",
			Flags:  append(serviceFlags(), cli.BoolFlag{Name: "json", Usage: "Print a structured result including the next consultation time"}),
			Action: cli.ActionFunc(renewalInfo)},
	)
	return cmd
}

func authorizationFileFlag() cli.Flag {
	return cli.StringFlag{Name: "authorization-file", Usage: "Private file containing the exact authorization URL from order show"}
}

func serviceFlags() []cli.Flag {
	return append([]cli.Flag{
		cli.StringFlag{Name: "acme", Usage: "Selected ACME directory URL"},
		flags.Root, flags.Context,
	}, cautils.TransportFlags()...)
}

func managed(name, usage, category string, narg int, extra ...cli.Flag) cli.Command {
	options := append(serviceFlags(),
		cli.StringFlag{Name: "acme-account-file", Usage: "Existing encrypted account credential"},
		cli.StringFlag{Name: "acme-account-password-file", Usage: "Password file for the account credential"})
	return cli.Command{Name: name, Usage: usage, Flags: append(options, extra...), Action: cli.ActionFunc(func(cmd *cli.Context) error {
		if err := errs.NumberOfArguments(cmd, narg); err != nil {
			return err
		}
		if name == "update" && (cmd.Bool("clear-contacts") == (len(cmd.StringSlice("contact")) > 0)) {
			return errors.New("choose either --contact or --clear-contacts")
		}
		if name == "rotate-key" && cmd.String("new-account-file") == "" {
			return errs.RequiredFlag(cmd, "new-account-file")
		}
		ctx, stop := cautils.CommandContext()
		defer stop()
		client, account, err := cautils.ManagedAccount(ctx, cmd)
		if err != nil {
			return errors.New("cannot authenticate the selected ACME account")
		}
		switch category {
		case "account":
			switch name {
			case "update":
				contacts := append([]string{}, cmd.StringSlice("contact")...)
				account, err = client.UpdateGenericACMEAccountContext(ctx, contacts)
			case "deactivate":
				account, err = client.DeactivateGenericACMEAccountContext(ctx)
			case "rotate-key":
				account, err = cautils.RotateManagedAccount(ctx, cmd, client)
				if err != nil {
					return err
				}
			}
			if err != nil || account == nil || account.OrdersURL != client.AccountURL()+"/orders" {
				return fmt.Errorf("%w: account change not confirmed, inspect account state before retrying", cautils.ACMEFailure(err))
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"account": client.AccountURL(), "status": account.Status, "contact": account.Contact, "orders": account.OrdersURL})
		case "order":
			if name == "list" {
				orders, err := client.GetAccountOrdersContext(ctx)
				if err != nil {
					return errors.New("cannot read the complete orders list")
				}
				for _, ref := range orders {
					if err := client.ValidateAccountResource(ref, "order"); err != nil {
						return err
					}
				}
				return json.NewEncoder(os.Stdout).Encode(map[string]any{"orders": orders})
			}
			ref, err := cautils.ReadManagedOrderReference(cmd.String("order-file"))
			if err != nil {
				return err
			}
			order, err := client.ReadManagedOrderContext(ctx, ref)
			if err != nil {
				return errors.New("cannot verify the selected order")
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]any{
				"order": ref, "status": order.Status, "identifiers": order.Identifiers, "authorizations": order.AuthorizationURLs, "certificate": order.CertificateURL,
			})
		case "authorization":
			ref, err := cautils.ReadManagedOrderReference(cmd.String("authorization-file"))
			if err != nil {
				return errors.New("a private --authorization-file is required")
			}
			if err := client.ValidateAccountResource(ref, "authz"); err != nil {
				return err
			}
			var authorization *protocol.Authorization
			if name == "deactivate" {
				authorization, err = client.DeactivateGenericAuthorizationContext(ctx, ref)
			} else {
				authorization, err = client.GetGenericAuthorizationContext(ctx, ref)
			}
			if err != nil {
				return fmt.Errorf("%w: authorization state not confirmed", cautils.ACMEFailure(err))
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"authorization": ref, "status": authorization.Status, "identifier": authorization.Identifier, "wildcard": authorization.Wildcard})
		}
		return errors.New("unsupported ACME operation")
	})}
}

func renewalInfo(cmd *cli.Context) error {
	if err := errs.NumberOfArguments(cmd, 1); err != nil {
		return err
	}
	if cmd.String("root") == "" {
		return errs.RequiredFlag(cmd, "root")
	}
	chain, err := pemutil.ReadCertificateBundle(cmd.Args().First())
	if err != nil {
		return err
	}
	if len(chain) == 0 || chain[0].IsCA {
		return errors.New("an end-entity certificate is required")
	}
	leaf := chain[0]
	identifier, err := protocol.ARIIdentifier(leaf)
	if err != nil {
		return err
	}
	directory := cmd.String("acme")
	opts, err := cautils.TransportOptions(cmd, directory, ca.WithNoDefaultIdentity(), ca.WithRootFile(cmd.String("root")))
	if err != nil {
		return err
	}
	ctx, stop := cautils.CommandContext()
	defer stop()
	client, err := ca.NewRenewalInfoClientContext(ctx, directory, opts...)
	var info *ca.ACMERenewalInfo
	if err == nil {
		info, err = client.GetRenewalInfo(ctx, leaf)
	}
	if err != nil {
		if cmd.Bool("json") {
			if writeErr := json.NewEncoder(os.Stdout).Encode(map[string]any{"available": false, "certID": identifier}); writeErr != nil {
				return writeErr
			}
		}
		return fmt.Errorf("%w: renewal information unavailable", cautils.ServiceUnavailable)
	}
	next := time.Now().UTC().Add(info.RetryAfter)
	if cmd.Bool("json") {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"available": true, "certID": identifier, "suggestedWindow": info.SuggestedWindow, "nextCheck": next, "explanationURL": info.ExplanationURL,
		})
	}
	_, err = fmt.Fprintf(os.Stdout, "Renew between %s and %s. Check again at %s.\n", info.SuggestedWindow.Start, info.SuggestedWindow.End, next)
	return err
}
