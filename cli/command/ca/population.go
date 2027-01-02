// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/urfave/cli"
)

func populationGroupCommand() cli.Command {
	return cli.Command{
		Name:  "group",
		Usage: "inspect certificate membership and prepare changes on the running authority",
		Subcommands: cli.Commands{
			populationCommand("group.create", "prepare a new named group", "<name>", "description access"),
			populationCommand("group.list", "list groups and member counts", "", "format"),
			populationCommand("group.show", "inspect one group", "<name>", ""),
			populationCommand("group.update", "prepare group metadata and access settings", "<name>", "description access"),
			populationCommand("group.rename", "prepare a new name for a stable group ID", "<name>", "name"),
			populationCommand("group.clone", "prepare an inactive copy of a group's policy", "<name>", "name"),
			populationCommand("group.disable", "prepare a suspension of new memberships", "<name>", ""),
			populationCommand("group.enable", "prepare reactivation of a group", "<name>", ""),
			populationCommand("group.archive", "prepare archival of a group", "<name>", ""),
			populationCommand("group.delete", "prepare deletion of an unreferenced empty group", "<name>", ""),
			populationCommand("group.move", "prepare a movement of selected certificates", "", "from to thumbprint input filter"),
			populationCommand("group.split", "prepare a subset transfer between existing groups", "", "from to thumbprint input filter key-algorithm key-size"),
			populationCommand("group.merge", "prepare a transfer from comma-separated groups to one existing group", "", "from to"),
			populationCommand("group.search", "search authorized certificates", "", "group thumbprint input filter at format"),
			populationCommand("group.history", "inspect historical membership movements", "", "group thumbprint format"),
			{Name: "plan", Usage: "review, approve and activate exact population plans", Subcommands: cli.Commands{
				populationCommand("plan.list", "list visible plans", "", "format"),
				populationCommand("plan.show", "inspect the reviewed change and its fingerprint", "", "fingerprint"),
				populationCommand("plan.approve", "approve exactly one reviewed plan without activating it", "", "fingerprint"),
				populationCommand("plan.apply", "activate a previously approved plan", "", "fingerprint"),
			}},
		},
	}
}

func populationPolicyCommand(base cli.Command) cli.Command {
	base.Subcommands = append(base.Subcommands,
		populationCommand("policy.show", "inspect active policy and effective constraints", "", "group at"),
		populationCommand("policy.timeline", "list operation windows for one group", "", "group at format"),
		populationCommand("policy.evaluate", "simulate a decision without signing or reserving a certificate", "", "group operation at thumbprint facts algorithm"),
		populationCommand("policy.audit", "check policy compatibility and future transitions", "", "group at format"),
		populationCommand("policy.set", "prepare an explicit population policy revision", "", "group file"),
		populationCommand("policy.clear", "prepare withdrawal of a group's active policy", "", "group"),
		populationCommand("policy.remove-profile", "prepare removal of a subject profile from selected groups", "", "groups algorithm"),
		cli.Command{Name: "restriction", Usage: "manage cross-group cryptographic restrictions", Subcommands: cli.Commands{
			populationCommand("restriction.list", "inspect restrictions", "", "group name at format"),
			populationCommand("restriction.set", "prepare a restriction version", "", "file"),
			populationCommand("restriction.remove", "prepare withdrawal of a restriction", "", "name"),
		}},
		cli.Command{Name: "exception", Usage: "manage scoped, expiring exceptions", Subcommands: cli.Commands{
			populationCommand("exception.list", "inspect exceptions", "", "group name at thumbprint format"),
			populationCommand("exception.set", "prepare an exception version", "", "file"),
			populationCommand("exception.revoke", "prepare early revocation of an exception", "", "name"),
		}},
	)
	return base
}

func populationCryptoCommand() cli.Command {
	return cli.Command{Name: "crypto", Usage: "inspect algorithm use and exposure", Subcommands: cli.Commands{
		populationCommand("crypto.summary", "summarize certificate and issuer dependencies", "", "group at thumbprint input filter format"),
		populationCommand("crypto.inventory", "list registered certificates including unaffected certificates", "", "group at algorithm thumbprint input filter format"),
		populationCommand("crypto.impact", "list certificate exposure without changing any policy", "", "group at algorithm thumbprint input filter format"),
	}}
}

func populationProposal(action string) bool {
	switch action {
	case "group.create", "group.update", "group.rename", "group.clone", "group.disable", "group.enable",
		"group.archive", "group.delete", "group.move", "group.split", "group.merge",
		"policy.set", "policy.clear", "policy.remove-profile", "restriction.set", "restriction.remove", "exception.set", "exception.revoke":
		return true
	}
	return false
}

func populationCommand(action, usage, args, options string) cli.Command {
	_, name, _ := strings.Cut(action, ".")
	proposal := populationProposal(action)
	if proposal {
		options += " reason"
	} else if action != "plan.approve" && action != "plan.apply" {
		options += " cursor limit"
	}
	if strings.Contains(options, "file") || strings.Contains(options, "facts") || strings.Contains(options, "input") || strings.Contains(options, "access") {
		options += " max-input-bytes"
	}
	names := strings.Fields(options)
	flags := guidedFlags(names...)
	for i, f := range flags {
		if field, ok := f.(cli.StringSliceFlag); ok {
			if help := populationFlagHelp(field.Name); help != "" {
				field.Usage = help
				flags[i] = field
			}
		}
	}
	flags = append(flags, cli.BoolFlag{Name: "json", EnvVar: step.IgnoreEnvVar, Usage: "Print the complete administrative JSON result"})
	if proposal {
		flags = append(flags, cli.BoolFlag{Name: "preview", EnvVar: step.IgnoreEnvVar, Usage: "Prepare a reviewable plan only (always required behavior)"})
	}
	if action == "restriction.set" {
		flags = append(flags, cli.BoolFlag{Name: "emergency", EnvVar: step.IgnoreEnvVar, Usage: "Request an urgent restriction with an explicit justification, still subject to approval"})
	}
	return cli.Command{
		Name: name, Usage: usage, ArgsUsage: args, Flags: flags,
		Action: command.ActionFunc(func(ctx *cli.Context) error {
			params := make(map[string]string, len(names))
			for _, flag := range names {
				if !ctx.IsSet(flag) {
					continue
				}
				values := ctx.StringSlice(flag)
				if len(values) != 1 || values[0] == "" {
					return fmt.Errorf("supply --%s once with a nonempty value", flag)
				}
				params[flag] = values[0]
			}
			if proposal && ctx.IsSet("preview") && !ctx.Bool("preview") {
				return errors.New("preparation cannot activate a population plan")
			}
			if args == "" && ctx.NArg() != 0 || args != "" && ctx.NArg() != 1 {
				return errors.New("unexpected population command arguments")
			}
			format := params["format"]
			if ctx.Bool("json") {
				if format != "" && format != "json" {
					return errors.New("--json conflicts with --format")
				}
				format = "json"
			}
			switch format {
			case "", "table", "json", "csv", "html":
			default:
				return errors.New("--format must be table, json, csv or html")
			}
			if format == "" && slices.Contains(names, "format") {
				format = "table"
			}
			request, err := populationInput(action, ctx.Args().First(), params, ctx.Bool("emergency"))
			if err != nil {
				return err
			}
			client, err := cautils.NewAdminClient(ctx)
			if err != nil {
				return err
			}
			op, cancel := cautils.AdminCommandContext()
			defer cancel()
			view, err := client.PopulationWithContext(op, request)
			if err != nil {
				return err
			}
			return writePopulation(ctx.App.Writer, view, format, request)
		}),
	}
}

func populationFlagHelp(name string) string {
	switch name {
	case "format":
		return "Output one page as table (default), json, csv or standalone html on stdout"
	case "thumbprint":
		return "SHA-256 fingerprint of the exact certificate DER"
	case "fingerprint":
		return "Lowercase SHA-256 fingerprint of the reviewed plan"
	case "input":
		return "Single-column CSV of certificate fingerprints"
	case "file":
		return "JSON document containing the proposed policy, restriction or exception"
	case "facts":
		return "JSON document containing public facts for simulation"
	case "access":
		return "JSON array of authorized bindings. [] removes named access or restores implicit access on default"
	case "filter":
		return "Typed certificate selection expression"
	case "reason":
		return "Operator justification for the proposed change"
	case "limit":
		return "Maximum number of results per page"
	case "cursor":
		return "Opaque continuation returned by the preceding page"
	case "at":
		return "RFC 3339 instant with zone and whole seconds"
	case "operation":
		return "One of issue, renew or rekey"
	case "max-input-bytes":
		return "Maximum bytes per local input file (default 8 MiB)"
	}
	return ""
}
