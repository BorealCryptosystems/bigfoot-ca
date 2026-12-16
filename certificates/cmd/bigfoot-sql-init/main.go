// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Command bigfoot-sql-init prepares a new Bigfoot CA SQL schema and its
// immutable authority role while all CA instances using that schema are off.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
)

type initOptions struct {
	configPath       string
	offlineConfirmed bool
}

func parseInitOptions(args []string) (initOptions, error) {
	var options initOptions
	flags := flag.NewFlagSet("bigfoot-sql-init", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&options.configPath, "config", "", "Bigfoot CA configuration")
	flags.BoolVar(&options.offlineConfirmed, "offline-confirmed", false,
		"confirm that all CA instances using this SQL schema are stopped")
	if err := flags.Parse(args); err != nil {
		return options, err
	}
	if flags.NArg() != 0 || options.configPath == "" || !options.offlineConfirmed {
		return options, errors.New("config and offline confirmation are required")
	}
	return options, nil
}

func run(args []string) error {
	options, err := parseInitOptions(args)
	if err != nil {
		return err
	}
	cfg, err := config.LoadConfiguration(options.configPath)
	if err != nil {
		return err
	}
	return ca.InitializeSQLAuthority(cfg)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stdout, "Bigfoot CA SQL schema initialized")
}
