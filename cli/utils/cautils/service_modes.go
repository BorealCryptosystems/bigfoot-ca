// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"errors"
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/step"
)

// RegisterServiceFlags attaches the service identity only where an endpoint
// exists. Bootstrap has no trusted peer yet. Health declares its own flags.
func RegisterServiceFlags(commands cli.Commands) {
	registerServiceFlags(commands, "")
}

func registerServiceFlags(commands cli.Commands, group string) {
	for i := range commands {
		cmd := &commands[i]
		if len(cmd.Subcommands) != 0 {
			registerServiceFlags(cmd.Subcommands, cmd.Name)
			continue
		}
		switch cmd.Name {
		case "init", "bootstrap", "health":
			continue
		}
		for _, flag := range cmd.Flags {
			if flag.GetName() == "ca-url" {
				cmd.Flags = append(cmd.Flags, TransportFlags()...)
				// Check incompatible explicit options before the normal
				// context selection and config defaults hook runs.
				step.SetEnvVar(cmd)
				before := cmd.Before
				cmd.Before = func(ctx *cli.Context) error {
					if err := checkServiceMode(ctx, group); err != nil {
						return err
					}
					if before != nil {
						return before(ctx)
					}
					return nil
				}
				break
			}
		}
	}
}

// IsSet in urfave/cli v1 includes environment defaults. Walk the already
// parsed command's arguments to distinguish explicit choices (even empty)
// from defaults. Consume values, so a path or subject cannot act as a flag.
func explicitOptions(ctx *cli.Context) map[string]bool {
	seen := make(map[string]bool)
	byName := make(map[string]cli.Flag)
	for _, f := range ctx.Command.Flags {
		names := strings.Split(f.GetName(), ",")
		for _, name := range names {
			byName[strings.TrimSpace(name)] = f
		}
		if ctx.Parent() == nil && ctx.IsSet(names[0]) {
			seen[names[0]] = true
		}
	}
	if ctx.Parent() == nil {
		return seen
	}
	args := ctx.Parent().Args().Tail()
	for len(args) != 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name, _, attached := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		f := byName[name]
		if f == nil {
			continue
		}
		canonical, _, _ := strings.Cut(f.GetName(), ",")
		seen[canonical] = true
		switch f.(type) {
		case cli.BoolFlag, *cli.BoolFlag, cli.BoolTFlag, *cli.BoolTFlag:
		default:
			if !attached && len(args) > 0 {
				args = args[1:]
			}
		}
	}
	return seen
}

// TransportFlagsSet also detects an explicitly supplied empty password path.
func TransportFlagsSet(ctx *cli.Context) bool {
	for _, flag := range TransportFlags() {
		if ctx.IsSet(flag.GetName()) {
			return true
		}
	}
	return false
}

// ExplicitServiceTarget prevents an unavailable remote administration API
// from being silently replaced by a local writer.
func ExplicitServiceTarget(ctx *cli.Context) bool {
	if TransportFlagsSet(ctx) {
		return true
	}
	for name := range explicitOptions(ctx) {
		if name == "ca-url" || name == "root" || name == "context" || strings.HasPrefix(name, "admin-") {
			return true
		}
	}
	return false
}

func checkServiceMode(ctx *cli.Context, group string) error {
	explicit := explicitOptions(ctx)
	var offline, config, scopedStatus bool
	for _, f := range ctx.Command.Flags {
		switch f.GetName() {
		case "offline":
			offline = true
		case "ca-config":
			config = true
		case "issuer-sha256":
			scopedStatus = true
		}
	}
	if offline && ctx.Bool("offline") {
		if scopedStatus {
			for name := range explicit {
				switch name {
				case "offline", "ca-config", "authority-id", "issuer-sha256", "json":
				default:
					return errors.New("offline status cannot use online credentials or endpoints")
				}
			}
		}
		if TransportFlagsSet(ctx) {
			return errors.New("offline operation cannot use a TLS client identity")
		}
		return nil
	}
	if offline && config && explicit["ca-config"] {
		return errors.New("--ca-config requires --offline")
	}
	if group == "provisioner" && config && !offline {
		if explicit["ca-config"] && ExplicitServiceTarget(ctx) {
			return errors.New("local configuration cannot use online credentials or endpoints")
		}
		for name := range explicit {
			if ctx.Command.Name == "list" && !ctx.Bool("admin") && strings.HasPrefix(name, "admin-") {
				return errors.New("administrative credentials require --admin")
			}
		}
	}
	if TransportFlagsSet(ctx) && (ctx.Command.Name == "logout" && ctx.Bool("all") || ctx.Command.Name == "config" && ctx.String("team") != "") {
		return errors.New("cannot select a service identity for this operation")
	}
	return nil
}
