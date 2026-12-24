package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/usage"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/command/version"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/internal/plugin"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"

	// Enabled cas interfaces.
	_ "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/cloudcas"
	_ "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	_ "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/stepcas"

	// Enabled commands
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/api"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/base64"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/beta"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/ca"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/capabilities"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/certificate"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/completion"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/context"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/crl"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/crypto"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/fileserver"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/oauth"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/path"
	_ "github.com/BorealCryptosystems/bigfoot-ca/cli/command/ssh"
)

func Run() {
	os.Exit(run())
}

type messengerError interface {
	error
	Message() string
}

func run() int {
	defer panicHandler()

	// initialize step environment.
	if err := step.Init(); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}

	// create new instance of app
	app := newApp(os.Stdout, os.Stderr)

	if err := app.Run(os.Args); err != nil {
		if messenger, ok := errors.AsType[messengerError](err); ok {
			if os.Getenv("BIGFOOTDEBUG") == "1" {
				fmt.Fprintf(os.Stderr, "%+v\n\n%s", err, messenger.Message())
			} else {
				fmt.Fprintln(os.Stderr, messenger.Message())
				fmt.Fprintln(os.Stderr, "Re-run with BIGFOOTDEBUG=1 for more info.")
			}
		} else {
			if os.Getenv("BIGFOOTDEBUG") == "1" {
				fmt.Fprintf(os.Stderr, "%+v\n", err)
			} else {
				fmt.Fprintln(os.Stderr, err)
			}
		}

		// Only trusted integration outcome types affect process status.
		// Preserve the historical generic status for all other errors.
		if outcome, ok := errors.AsType[interface {
			error
			OperationExitStatus() int
		}](err); ok {
			if code := outcome.OperationExitStatus(); code >= 2 && code <= 5 {
				return code
			}
		}
		return 1
	}

	return 0
}

var stepAppName = "bigfoot"

func SetName(appName string) {
	if appName != "" {
		stepAppName = appName
	}
}

func newApp(stdout, stderr io.Writer) *cli.App {
	// Define default file writers and prompters for go.step.sm/crypto
	pemutil.WriteFile = fileutil.WriteFile
	pemutil.PromptPassword = func(msg string) ([]byte, error) {
		return ui.PromptPassword(msg)
	}
	jose.PromptPassword = func(msg string) ([]byte, error) {
		return ui.PromptPassword(msg)
	}

	// Override global framework components
	cli.VersionPrinter = func(c *cli.Context) {
		version.Command(c)
	}
	cli.AppHelpTemplate = usage.AppHelpTemplate
	cli.SubcommandHelpTemplate = usage.SubcommandHelpTemplate
	cli.CommandHelpTemplate = usage.CommandHelpTemplate
	cli.HelpPrinter = usage.HelpPrinter
	cli.FlagNamePrefixer = usage.FlagNamePrefixer
	cli.FlagStringer = stringifyFlag

	// Configure cli app
	app := cli.NewApp()
	app.Name = stepAppName
	app.HelpName = stepAppName
	app.Usage = "plumbing for distributed systems"
	app.Version = step.Version()
	app.Commands = command.Retrieve()
	app.Flags = append(app.Flags, cli.HelpFlag)
	app.EnableBashCompletion = true
	app.Copyright = fmt.Sprintf("(c) 2018-%d Smallstep Labs, Inc.", time.Now().Year())

	// Flag of custom configuration flag
	app.Flags = append(app.Flags, cli.StringFlag{
		Name:  "config",
		Usage: "path to the config file to use for CLI flags",
	})
	app.Flags = append(app.Flags, cli.Int64Flag{
		Name:   "composite-max-bytes",
		Value:  utils.DefaultCompositeMaxBytes,
		EnvVar: "BIGFOOT_COMPOSITE_MAX_BYTES",
		Usage:  "Maximum total bytes read from one composite certificate input or CA response.",
	})
	app.Flags = append(app.Flags, cli.Int64Flag{
		Name:   "slh-max-bytes",
		Value:  208 << 20,
		EnvVar: "BIGFOOT_SLH_MAX_BYTES",
		Usage:  "Maximum total bytes read from one SLH certificate input or CA response.",
	})
	app.Flags = append(app.Flags,
		cli.StringFlag{Name: "authority-id", Usage: "Stable logical CA ID for an SLH application proof."},
		cli.StringFlag{Name: "provisioner-id", Usage: "Stable authorizing provisioner ID for an SLH application proof."},
		cli.BoolFlag{Name: "slh-proof-reference-only", Usage: "Use the SHA-256 thumbprint of a certificate already indexed by the CA."},
		cli.Int64Flag{Name: "slh-proof-max-jws-bytes", Usage: "Maximum encoded SLH proof JWS size in bytes."},
		cli.Int64Flag{Name: "slh-proof-max-csr-bytes", Usage: "Maximum DER size of an SLH proof CSR in bytes."},
		cli.Int64Flag{Name: "slh-proof-max-certificate-bytes", Usage: "Maximum DER size of one SLH proof certificate in bytes."},
		cli.Int64Flag{Name: "slh-proof-max-chain-bytes", Usage: "Maximum total DER size of an SLH proof chain in bytes."},
		cli.Int64Flag{Name: "slh-proof-max-application-bytes", Usage: "Maximum decoded SLH proof application content in bytes."},
		cli.IntFlag{Name: "slh-proof-max-certificates", Usage: "Maximum number of SLH proof certificates."},
		cli.Int64Flag{Name: "slh-proof-max-body-bytes", Usage: "Maximum encoded SLH proof request in bytes."},
		cli.Int64Flag{Name: "slh-proof-max-response-bytes", Usage: "Maximum encoded SLH proof response in bytes."},
		cli.Int64Flag{Name: "slh-proof-max-header-bytes", Usage: "Maximum protected SLH proof header in bytes."},
		cli.DurationFlag{Name: "slh-proof-lifetime", Usage: "Lifetime of an SLH proof, for example 120s."},
	)

	// Action runs on `bigfoot` or `bigfoot <command>` if the command is not enabled.
	app.Action = func(ctx *cli.Context) error {
		args := ctx.Args()
		if name := args.First(); name != "" {
			if file, err := plugin.LookPath(name); err == nil {
				return plugin.Run(ctx, file)
			}
			if name == "kms" {
				return fmt.Errorf("the %q plugin was not found; install a compatible bigfoot-kms-plugin in BIGFOOTPATH/plugins or PATH", name)
			}
			return cli.ShowCommandHelp(ctx, name)
		}
		return cli.ShowAppHelp(ctx)
	}

	// All non-successful output should be written to stderr
	app.Writer = stdout
	app.ErrWriter = stderr

	return app
}

func panicHandler() {
	if r := recover(); r != nil {
		if os.Getenv("BIGFOOTDEBUG") == "1" {
			fmt.Fprintf(os.Stderr, "%s\n", step.Version())
			fmt.Fprintf(os.Stderr, "Release Date: %s\n\n", step.ReleaseDate())
			panic(r)
		}

		fmt.Fprintln(os.Stderr, "Something unexpected happened.")
		fmt.Fprintln(os.Stderr, "If you want to help us debug the problem, please run:")
		fmt.Fprintf(os.Stderr, "BIGFOOTDEBUG=1 %q\n", strings.Join(os.Args, " ")) // #nosec G705 -- terminal output
		fmt.Fprintln(os.Stderr, "Retain the output for the Bigfoot CA maintainers.")
		os.Exit(2)
	}
}

func flagValue(f cli.Flag) reflect.Value {
	fv := reflect.ValueOf(f)
	for fv.Kind() == reflect.Pointer {
		fv = reflect.Indirect(fv)
	}
	return fv
}

var placeholderString = regexp.MustCompile(`<.*?>`)

func stringifyFlag(f cli.Flag) string {
	fv := flagValue(f)
	usg := fv.FieldByName("Usage").String()
	placeholder := placeholderString.FindString(usg)
	if placeholder == "" {
		switch f.(type) {
		case cli.BoolFlag, cli.BoolTFlag:
		default:
			placeholder = "<value>"
		}
	}
	return cli.FlagNamePrefixer(fv.FieldByName("Name").String(), placeholder) + "\t" + usg
}
