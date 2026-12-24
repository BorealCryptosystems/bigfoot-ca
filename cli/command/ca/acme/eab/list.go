package eab

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/pkg/errors"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/flags"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/cast"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

func listCommand() cli.Command {
	return cli.Command{
		Name:   "list",
		Action: cli.ActionFunc(listAction),
		Usage:  "list all ACME External Account Binding Keys",
		UsageText: `**bigfoot ca acme eab list** <provisioner> [<eab-key-reference>]
[**--limit**=<number>]
[**--admin-cert**=<file>] [**--admin-key**=<file>] [**--admin-subject**=<subject>]
[**--admin-provisioner**=<name>] [**--admin-password-file**=<file>]
[**--ca-url**=<uri>] [**--root**=<file>] [**--context**=<name>]`,
		Flags: []cli.Flag{
			flags.Limit,
			flags.NoPager,
			flags.AdminCert,
			flags.AdminKey,
			flags.AdminSubject,
			flags.AdminProvisioner,
			flags.AdminPasswordFile,
			flags.CaURL,
			flags.Root,
			flags.Context,
		},
		Description: `**bigfoot ca acme eab list** lists all ACME External Account Binding (EAB) Keys.

Output will go to stdout by default. If many EAB keys are stored in the ACME provisioner, output will be sent to $PAGER (when set). 

## POSITIONAL ARGUMENTS

<provisioner>
: Name of the provisioner to list ACME EAB keys for

<eab-key-reference>
: (Optional) reference (from external system) for the key to be listed


## EXAMPLES

List all ACME External Account Binding Keys:
'''
$ bigfoot ca acme eab list my_acme_provisioner
'''

Show ACME External Account Binding Key with specific reference:
'''
$ bigfoot ca acme eab list my_acme_provisioner my_reference
'''
`,
	}
}

func listAction(ctx *cli.Context) (err error) {
	if err := errs.MinMaxNumberOfArguments(ctx, 1, 2); err != nil {
		return err
	}

	args := ctx.Args()
	provisioner := args.Get(0)

	reference := ""
	if ctx.NArg() == 2 {
		reference = args.Get(1)
	}

	client, err := cautils.NewAdminClient(ctx)
	requestCtx, stop := cautils.AdminCommandContext()
	defer stop()
	if err != nil {
		return errors.Wrap(err, "error creating admin client")
	}

	var out io.Writer = os.Stdout
	var cmd *exec.Cmd
	var pipe io.WriteCloser
	if pager := os.Getenv("PAGER"); !ctx.Bool("no-pager") && pager != "" {
		if strings.ContainsAny(pager, " \t\n;&|<>") {
			return errors.New("invalid PAGER environment value")
		}
		cmd = exec.CommandContext(requestCtx, pager) // #nosec G702 -- operator-selected executable, no shell or arguments.
		if cmd.Err != nil {
			return errors.Wrap(cmd.Err, "invalid PAGER environment value")
		}
		pipe, err = cmd.StdinPipe()
		if err != nil {
			return errors.Wrap(err, "error setting pager input")
		}
		cmd.Stdout = os.Stdout
		out = pipe
		// Reap only our own process. SIGCHLD may belong to an unrelated child
		// and must never be interpreted as successful completion of this command.
		defer func() {
			closeErr := pipe.Close()
			if cmd.Process != nil {
				if waitErr := cmd.Wait(); err == nil && waitErr != nil {
					err = errors.Wrap(waitErr, "error waiting for $PAGER")
				}
			}
			if err == nil && closeErr != nil {
				err = errors.Wrap(closeErr, "error closing pager input")
			}
		}()
	}
	limit := ctx.Uint("limit")
	if reference != "" && ctx.IsSet("limit") {
		return errors.New("--limit applies only when listing external account keys")
	}
	if limit > ca.MaxExternalAccountKeyPageSize {
		return fmt.Errorf("external account key page limit exceeds %d", ca.MaxExternalAccountKeyPageSize)
	}
	cursor := ""
	seen := make(map[string]bool)
	format := "%-40s%-28s%-16s%-30s%-30s%-40s%s\n"
	firstIteration := true

	for {
		if seen[cursor] {
			return errors.New("repeated external account list cursor")
		}
		seen[cursor] = true
		options := []ca.AdminOption{ca.WithAdminCursor(cursor), ca.WithAdminLimit(cast.Int(limit))}
		eaksResponse, err := client.GetExternalAccountKeysPaginateWithContext(requestCtx, provisioner, reference, options...)
		if err != nil {
			return errors.Wrap(notImplemented(err), "error retrieving ACME EAB keys")
		}
		if firstIteration && len(eaksResponse.EAKs) == 0 {
			_, err = fmt.Printf("No ACME EAB keys stored for provisioner %s\n", provisioner)
			return err
		}
		if shouldStartPager := (firstIteration && cmd != nil); shouldStartPager {
			if err := cmd.Start(); err != nil {
				return errors.Wrap(err, "unable to start $PAGER")
			}

		}
		if firstIteration {
			if _, err = fmt.Fprintf(out, format, "Key ID", "Provisioner", "Key (masked)", "Created At", "Bound At", "Account", "Reference"); err != nil {
				return errors.Wrap(err, "error writing EAB headings")
			}
			firstIteration = false
		}
		for _, k := range eaksResponse.EAKs {
			cliEAK := toCLI(ctx, client, k)
			_, err = fmt.Fprintf(out, format, cliEAK.id, cliEAK.provisioner, "*****", cliEAK.createdAt, cliEAK.boundAt, cliEAK.account, cliEAK.reference)
			if err != nil {
				return errors.Wrap(err, "error writing ACME EAB key to output")
			}
		}
		if eaksResponse.NextCursor == "" {
			break
		}
		cursor = eaksResponse.NextCursor
	}

	return nil
}
