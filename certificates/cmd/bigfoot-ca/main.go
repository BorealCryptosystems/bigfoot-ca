package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"time"

	// Server profiler
	//nolint:gosec // profile server, if enabled runs on a different port
	_ "net/http/pprof"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/commands"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command/version"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/usage"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"

	// Enabled kms interfaces.
	_ "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/awskms"
	_ "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/azurekms"
	_ "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/cloudkms"
	_ "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	_ "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	_ "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/sshagentkms"
	_ "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/tpmkms"
	_ "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/yubikey"

	// Enabled cas interfaces.
	_ "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/cloudcas"
	_ "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	_ "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/stepcas"
	_ "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/vaultcas"
)

// commit and buildTime are filled in during build by the Makefile
var (
	BuildTime = "N/A"
	Version   = "N/A"
)

func init() {
	step.Set("Bigfoot CA", Version, BuildTime)
	authority.GlobalVersion.Version = Version
	// Add support for asking passwords
	pemutil.PromptPassword = func(msg string) ([]byte, error) {
		return ui.PromptPassword(msg)
	}
}

func exit(code int) {
	ui.Reset()
	os.Exit(code)
}

// appHelpTemplate contains the modified template for the main app
var appHelpTemplate = `## NAME
**{{.HelpName}}** -- {{.Usage}}
## USAGE
{{if .UsageText}}{{.UsageText}}{{else}}**{{.HelpName}}**{{if .Commands}} <command>{{end}} {{if .ArgsUsage}}{{.ArgsUsage}}{{else}}_[arguments]_{{end}}{{end}}{{if .Description}}
## DESCRIPTION
{{.Description}}{{end}}{{if .VisibleCommands}}
## COMMANDS
{{range .VisibleCategories}}{{if .Name}}{{.Name}}:{{end}}
|||
|---|---|{{range .VisibleCommands}}
| **{{join .Names ", "}}** | {{.Usage}} |{{end}}
{{end}}{{if .VisibleFlags}}{{end}}
## OPTIONS

{{range $index, $option := .VisibleFlags}}{{if $index}}
{{end}}{{$option}}
{{end}}{{end}}{{if .Copyright}}{{if len .Authors}}
## AUTHOR{{with $length := len .Authors}}{{if ne 1 $length}}S{{end}}{{end}}:
{{range $index, $author := .Authors}}{{if $index}}
{{end}}{{$author}}{{end}}{{end}}{{if .Version}}{{if not .HideVersion}}
## VERSION
{{.Version}}{{end}}{{end}}
## COPYRIGHT
{{.Copyright}}
## PRIVACY
The **bigfoot-ca** utility does not send usage statistics.
{{end}}
`

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "mtc" && os.Args[2] == "read-mirror-checkpoint" {
		if err := readMTCMirrorCheckpoint(context.Background(), os.Args[3:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "mtc" && (os.Args[2] == "prepare-mirror" || os.Args[2] == "change-mirror") {
		action := prepareMTCMirror
		if os.Args[2] == "change-mirror" {
			action = changeMTCMirror
		}
		if err := action(context.Background(), os.Args[3:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "mtc" && os.Args[2] == "bind-identity" {
		if err := bindMTCIdentity(context.Background(), os.Args[3:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// The static checker must not initialize contexts or start the profiler.
	if len(os.Args) >= 3 && os.Args[1] == "recovery" && os.Args[2] == "digest" {
		if err := recoveryDigest(os.Args[3:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "config" && os.Args[2] == "check" {
		if err := checkConfiguration(os.Args[3:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// initialize step environment.
	if err := step.Init(); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}

	// Initialize windows terminal
	ui.Init()

	// Override global framework components
	cli.VersionPrinter = func(c *cli.Context) {
		version.Command(c)
	}
	cli.AppHelpTemplate = appHelpTemplate
	cli.SubcommandHelpTemplate = usage.SubcommandHelpTemplate
	cli.CommandHelpTemplate = usage.CommandHelpTemplate
	cli.HelpPrinter = usage.HelpPrinter
	cli.FlagNamePrefixer = usage.FlagNamePrefixer
	cli.FlagStringer = stringifyFlag

	// Configure cli app
	app := cli.NewApp()
	app.Name = "bigfoot-ca"
	app.HelpName = "bigfoot-ca"
	app.Version = step.Version()
	app.Usage = "an online certificate authority for secure automated certificate management"
	app.UsageText = `**bigfoot-ca** [config] [**--context**=<name>] [**--password-file**=<file>]
[**--ssh-host-password-file**=<file>] [**--ssh-user-password-file**=<file>]
[**--issuer-password-file**=<file>] [**--resolver**=<addr>] [**--help**] [**--version**]`
	app.Description = `**bigfoot-ca** runs the Bigfoot Certificate Authority
using the given configuration.
Run **bigfoot-ca recovery digest <ca.json>** only on a stopped, isolated local store.
Run **bigfoot-ca config check [--json] <ca.json>** to inspect local X.509 policies without starting services.
Run **bigfoot-ca mtc bind-identity <absolute-ca.json> <authority-uuid>** with all writers stopped to bind an existing unbound MTC store.
Run **bigfoot-ca mtc prepare-mirror <absolute-old-ca.json> <absolute-new-mirror.json> <absolute-password-file>** with all writers stopped to prepare an existing mirror under a new cosigner ID. Save its public checkpoint output.
Run **bigfoot-ca mtc read-mirror-checkpoint <absolute-new-mirror.json>** with mirror writers stopped to read a completed preparation's note after lost output, without a password or a new signature.
Run **bigfoot-ca mtc change-mirror <absolute-old-ca.json> <absolute-new-ca.json> <absolute-checkpoint-note>** to admit that exact mirror head while retaining the CA ID and journal. Client trust updates remain explicit.
See the README.md for more detailed configuration documentation.
## POSITIONAL ARGUMENTS
<config>
: File that configures the operation of the Step CA; this file is generated
when you initialize Bigfoot CA using 'bigfoot ca init'
## EXIT CODES
This command will run indefinitely on success and return \>0 if any error occurs.
## EXAMPLES
These examples assume that you have already initialized your PKI by running
'bigfoot ca init'. If you have not completed this step please see the 'Getting Started'
section of the README.

Run the Step CA and prompt for password:
'''
$ bigfoot-ca $BIGFOOTPATH/config/ca.json
'''
Run the Step CA and read the password from a file - this is useful for
automating deployment:
'''
$ bigfoot-ca $BIGFOOTPATH/config/ca.json --password-file ./password.txt
'''
Run Bigfoot CA for the context selected with bigfoot and a custom password file:
'''
$ bigfoot context select ssh
$ bigfoot-ca --password-file ./password.txt
'''
Run the Step CA for the context named _mybiz_ and prompt for password:
'''
$ bigfoot-ca --context=mybiz
'''
Run the Step CA for the context named _mybiz_ and an alternate ca.json file:
'''
$ bigfoot-ca --context=mybiz other-ca.json
'''
Run the Step CA for the context named _mybiz_ and read the password from a file - this is useful for
automating deployment:
'''
$ bigfoot-ca --context=mybiz --password-file ./password.txt
'''
`
	app.Flags = append(app.Flags, commands.AppCommand.Flags...)
	app.Flags = append(app.Flags, cli.HelpFlag)
	app.Copyright = fmt.Sprintf("(c) 2018-%d Smallstep Labs, Inc.", time.Now().Year())

	// All non-successful output should be written to stderr
	app.Writer = os.Stdout
	app.ErrWriter = os.Stderr
	app.Commands = command.Retrieve()

	// Start the golang debug logger if environment variable is set.
	// See https://golang.org/pkg/net/http/pprof/
	debugProfAddr := os.Getenv("BIGFOOT_PROF_ADDR")
	if debugProfAddr != "" {
		go func() {
			srv := http.Server{
				Addr:              debugProfAddr,
				ReadHeaderTimeout: 15 * time.Second,
			}
			log.Println(srv.ListenAndServe())
		}()
	}

	app.Action = func(_ *cli.Context) error {
		// Hack to be able to run a the top action as a subcommand
		set := flag.NewFlagSet(app.Name, flag.ContinueOnError)
		set.Parse(os.Args)
		ctx := cli.NewContext(app, set, nil)
		return commands.AppCommand.Run(ctx)
	}

	if err := app.Run(os.Args); err != nil {
		if os.Getenv("BIGFOOTDEBUG") == "1" {
			fmt.Fprintf(os.Stderr, "%+v\n", err)
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		exit(1)
	}

	exit(0)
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
