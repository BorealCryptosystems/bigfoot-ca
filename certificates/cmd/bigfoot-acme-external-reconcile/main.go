// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Command bigfoot-acme-external-reconcile resumes one already signed classic
// ACME order while the CA is stopped. It never opens a listener or signer.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
)

var Version = "N/A"
var BuildTime = "N/A"

type singleValue struct {
	value string
	set   bool
}

func (v *singleValue) String() string {
	if v.set {
		return "set"
	}
	return ""
}

func (v *singleValue) Set(value string) error {
	if v.set {
		return errors.New("flag may be supplied only once")
	}
	v.value = value
	v.set = true
	return nil
}

type singleConfirmation struct {
	value bool
	set   bool
}

func (v *singleConfirmation) String() string {
	if v.value {
		return "true"
	}
	return "false"
}

func (v *singleConfirmation) IsBoolFlag() bool { return true }

func (v *singleConfirmation) Set(value string) error {
	if v.set {
		return errors.New("flag may be supplied only once")
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return errors.New("offline confirmation must be a boolean")
	}
	v.value = parsed
	v.set = true
	return nil
}

func validOrderID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func run(ctx context.Context, args []string) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("reconciliation context is unavailable")
	}
	flags := flag.NewFlagSet("bigfoot-acme-external-reconcile", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configPath, orderID singleValue
	var offline singleConfirmation
	flags.Var(&configPath, "config", "existing Bigfoot CA configuration file")
	flags.Var(&orderID, "order-id", "ACME order ID to reconcile")
	flags.Var(&offline, "offline-confirmed",
		"confirm all other CA writers are stopped and issuance state is backed up")
	if err := flags.Parse(args); err != nil {
		return errors.New("invalid reconciliation arguments")
	}
	if flags.NArg() != 0 || configPath.value == "" ||
		!validOrderID(orderID.value) || !offline.value {
		return errors.New("CA configuration, order ID and offline confirmation are required")
	}
	cfg, err := config.LoadConfiguration(configPath.value)
	if err != nil {
		return errors.New("cannot load CA configuration")
	}
	err = ca.ReconcileClassicExternalACMEOrder(ctx, cfg, orderID.value)
	if errors.Is(err, acmeNoSQL.ErrOrderV3Unavailable) {
		return errors.New("ACME order v3 is unavailable in this build")
	}
	if err != nil {
		return errors.New("external order reconciliation failed or is incomplete; inspect durable state before retrying")
	}
	return nil
}

func main() {
	if handled, err := maintenancecli.PrintInfo(os.Args[1:], "bigfoot-acme-external-reconcile",
		Version, BuildTime,
		"Usage: bigfoot-acme-external-reconcile --config CA.json --order-id ID --offline-confirmed", os.Stdout); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stdout, "External ACME order reconciliation completed with durable valid state")
}
