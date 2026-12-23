// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Command bigfoot-sql-init prepares a new Bigfoot CA SQL schema or enables
// exclusive administration on a stopped, compatible classical SQL authority.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
)

var Version = "N/A"
var BuildTime = "N/A"

type initOptions struct {
	configPath           string
	initDBPath           string
	store                string
	initPrincipal        string
	servicePrincipal     string
	expectedTarget       string
	authorityTarget      string
	stateTarget          string
	anchorTarget         string
	viewDomainID         string
	stateDomainID        string
	anchorDomainID       string
	inspectTarget        bool
	inspectDomainID      bool
	offlineConfirmed     bool
	enableExclusiveAdmin bool
}

type singleStringFlag struct {
	value *string
	set   bool
}

func (f *singleStringFlag) String() string {
	if f.set {
		return "set"
	}
	return ""
}

func (f *singleStringFlag) Set(value string) error {
	if f.set {
		return errors.New("flag may be supplied only once")
	}
	*f.value = value
	f.set = true
	return nil
}

type singleBoolFlag struct {
	value *bool
	set   bool
}

func (f *singleBoolFlag) String() string {
	if f.value == nil {
		return "false"
	}
	return strconv.FormatBool(*f.value)
}

func (f *singleBoolFlag) IsBoolFlag() bool { return true }

func (f *singleBoolFlag) Set(value string) error {
	if f.set {
		return errors.New("flag may be supplied only once")
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return errors.New("flag must be a boolean")
	}
	*f.value = parsed
	f.set = true
	return nil
}

func parseInitOptions(args []string) (initOptions, error) {
	var options initOptions
	flags := flag.NewFlagSet("bigfoot-sql-init", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Var(&singleStringFlag{value: &options.configPath},
		"config", "Bigfoot CA configuration")
	flags.Var(&singleStringFlag{value: &options.initDBPath},
		"init-db-config", "owner-only initialization DB configuration")
	flags.Var(&singleStringFlag{value: &options.store},
		"store", "authority, view, lifecycle-state, or lifecycle-anchor")
	flags.Var(&singleStringFlag{value: &options.initPrincipal},
		"init-principal", "separate SQL initializer account")
	flags.Var(&singleStringFlag{value: &options.servicePrincipal},
		"service-principal", "SQL runtime account to exclude")
	flags.Var(&singleStringFlag{value: &options.expectedTarget},
		"expected-target-sha256", "inspected SQL target digest")
	flags.Var(&singleStringFlag{value: &options.authorityTarget},
		"authority-target-sha256", "inspected authority target when initializing view")
	flags.Var(&singleStringFlag{value: &options.stateTarget},
		"lifecycle-state-target-sha256", "inspected lifecycle state target when initializing view")
	flags.Var(&singleStringFlag{value: &options.anchorTarget},
		"lifecycle-anchor-target-sha256", "inspected lifecycle anchor target when initializing view")
	flags.Var(&singleStringFlag{value: &options.viewDomainID},
		"view-domain-id", "initialized MTC SQL signing view domain ID")
	flags.Var(&singleStringFlag{value: &options.stateDomainID},
		"lifecycle-state-domain-id", "initialized MTC SQL lifecycle state domain ID")
	flags.Var(&singleStringFlag{value: &options.anchorDomainID},
		"lifecycle-anchor-domain-id", "initialized MTC SQL lifecycle anchor domain ID")
	flags.Var(&singleBoolFlag{value: &options.inspectTarget},
		"inspect-target", "show SQL target digest without DDL")
	flags.Var(&singleBoolFlag{value: &options.inspectDomainID},
		"inspect-domain-id", "show initialized MTC SQL domain ID without DDL")
	flags.Var(&singleBoolFlag{value: &options.offlineConfirmed}, "offline-confirmed",
		"confirm that the SQL runtime account is excluded")
	flags.Var(&singleBoolFlag{value: &options.enableExclusiveAdmin}, "enable-exclusive-admin",
		"upgrade an existing stopped classical SQL authority to exclusive administration")
	if err := flags.Parse(args); err != nil {
		return options, errors.New("invalid SQL initializer arguments")
	}
	if flags.NArg() != 0 || options.configPath == "" || options.initDBPath == "" {
		return options, errors.New("CA and initialization DB configurations are required")
	}
	if options.store == "" {
		options.store = "authority"
	}
	if options.store != "authority" && options.store != "view" &&
		options.store != string(ca.MTCLifecycleSQLState) &&
		options.store != string(ca.MTCLifecycleSQLAnchor) {
		return options, errors.New("SQL store selection is invalid")
	}
	if options.enableExclusiveAdmin && (options.inspectTarget || options.inspectDomainID ||
		options.store != "authority" || options.viewDomainID != "" ||
		options.stateDomainID != "" || options.anchorDomainID != "") {
		return options, errors.New("exclusive administration requires an offline classical authority upgrade")
	}
	if options.inspectTarget && options.inspectDomainID {
		return options, errors.New("select only one SQL inspection mode")
	}
	if options.inspectDomainID && options.store == "authority" {
		return options, errors.New("the authority store has no MTC domain ID")
	}
	if options.inspectTarget || options.inspectDomainID {
		if options.offlineConfirmed || options.expectedTarget != "" ||
			options.initPrincipal != "" || options.servicePrincipal != "" ||
			options.authorityTarget != "" || options.stateTarget != "" ||
			options.anchorTarget != "" || options.viewDomainID != "" ||
			options.stateDomainID != "" || options.anchorDomainID != "" {
			return options, errors.New("SQL inspection accepts only configuration files")
		}
		return options, nil
	}
	if !options.offlineConfirmed || options.initPrincipal == "" ||
		options.servicePrincipal == "" ||
		options.initPrincipal == options.servicePrincipal ||
		len(options.initPrincipal) > 288 || len(options.servicePrincipal) > 288 ||
		strings.IndexFunc(options.initPrincipal, unicode.IsControl) >= 0 ||
		strings.IndexFunc(options.servicePrincipal, unicode.IsControl) >= 0 ||
		len(options.expectedTarget) != 2*sha256.Size {
		return options, errors.New("distinct SQL principals, inspected target and offline confirmation are required")
	}
	if options.store != "view" && (options.authorityTarget != "" ||
		options.stateTarget != "" || options.anchorTarget != "") {
		return options, errors.New("target exclusions apply only to the MTC view")
	}
	if options.store != "authority" && (options.viewDomainID != "" ||
		options.stateDomainID != "" || options.anchorDomainID != "") {
		return options, errors.New("MTC domain IDs apply only to authority initialization")
	}
	return options, nil
}

func parseTargetDigest(value string) ([sha256.Size]byte, error) {
	return parseNonzeroHex32(value, "SQL target SHA-256")
}

func parseDomainID(value string) ([sha256.Size]byte, error) {
	return parseNonzeroHex32(value, "MTC SQL domain ID")
}

func parseNonzeroHex32(value, label string) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	if len(value) != 2*sha256.Size || value != strings.ToLower(value) {
		return digest, fmt.Errorf("%s is invalid", label)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return digest, fmt.Errorf("%s is invalid", label)
	}
	copy(digest[:], decoded)
	if digest == ([sha256.Size]byte{}) {
		return digest, fmt.Errorf("%s is zero", label)
	}
	return digest, nil
}

func runWithOutput(ctx context.Context, args []string, output io.Writer) error {
	if ctx == nil || ctx.Err() != nil || output == nil {
		return errors.New("initialization context is unavailable")
	}
	options, err := parseInitOptions(args)
	if err != nil {
		return err
	}
	configPath, err := filepath.Abs(options.configPath)
	if err != nil {
		return errors.New("cannot resolve CA configuration path")
	}
	initDBPath, err := filepath.Abs(options.initDBPath)
	if err != nil {
		return errors.New("cannot resolve initialization DB configuration path")
	}
	cfg, err := maintenancecli.LoadOwnerOnlyCAConfig(configPath)
	if err != nil {
		return errors.New("cannot load CA configuration")
	}
	initDB, err := readInitDBConfig(initDBPath)
	if err != nil {
		return err
	}
	if options.inspectTarget {
		var digest [sha256.Size]byte
		switch options.store {
		case "authority":
			digest, err = ca.SQLAuthorityTargetDigest(ctx, &initDB)
		case "view":
			digest, err = ca.MTCSQLViewTargetDigest(ctx, cfg, &initDB)
		default:
			digest, err = ca.MTCLifecycleSQLTargetDigest(ctx, cfg,
				ca.MTCLifecycleSQLStore(options.store), &initDB)
		}
		if err != nil {
			return errors.New("cannot inspect SQL initialization target")
		}
		_, err = fmt.Fprintln(output, hex.EncodeToString(digest[:]))
		return err
	}
	if options.inspectDomainID {
		id, inspectErr := ca.MTCSQLDomainID(ctx, cfg, options.store,
			&initDB)
		if inspectErr != nil {
			return errors.New("cannot inspect MTC SQL domain ID")
		}
		_, err = fmt.Fprintln(output, hex.EncodeToString(id[:]))
		return err
	}
	expected, err := parseTargetDigest(options.expectedTarget)
	if err != nil {
		return err
	}
	switch options.store {
	case "authority":
		if options.enableExclusiveAdmin {
			err = ca.EnableExclusiveSQLAdmin(ctx, cfg, &initDB,
				options.initPrincipal, options.servicePrincipal, expected)
		} else if cfg.MTC == nil {
			if options.viewDomainID != "" || options.stateDomainID != "" ||
				options.anchorDomainID != "" {
				return errors.New("MTC domain IDs require an MTC authority")
			}
			err = ca.InitializeEmptySQLAuthority(ctx, cfg, &initDB,
				options.initPrincipal, options.servicePrincipal, expected)
		} else {
			var domains ca.MTCSQLDomainIDs
			if domains.View, err = parseDomainID(options.viewDomainID); err != nil {
				return errors.New("MTC SQL view domain ID is invalid")
			}
			if cfg.MTC.Lifecycle != nil {
				if domains.State, err = parseDomainID(options.stateDomainID); err != nil {
					return errors.New("MTC SQL state domain ID is invalid")
				}
				if domains.Anchor, err = parseDomainID(options.anchorDomainID); err != nil {
					return errors.New("MTC SQL anchor domain ID is invalid")
				}
			} else if options.stateDomainID != "" ||
				options.anchorDomainID != "" {
				return errors.New("MTC SQL lifecycle domain IDs require lifecycle configuration")
			}
			err = ca.InitializeEmptySQLAuthority(ctx, cfg, &initDB,
				options.initPrincipal, options.servicePrincipal, expected,
				domains)
		}
	case "view":
		if cfg.MTC == nil || options.authorityTarget == "" ||
			cfg.MTC.Lifecycle != nil &&
				(options.stateTarget == "" || options.anchorTarget == "") ||
			cfg.MTC.Lifecycle == nil &&
				(options.stateTarget != "" || options.anchorTarget != "") {
			return errors.New("MTC view target exclusions are incomplete")
		}
		labels := []string{options.authorityTarget}
		if cfg.MTC.Lifecycle != nil {
			labels = append(labels, options.stateTarget,
				options.anchorTarget)
		}
		excluded := make([][sha256.Size]byte, 0, len(labels))
		for _, label := range labels {
			digest, parseErr := parseTargetDigest(label)
			if parseErr != nil {
				return parseErr
			}
			excluded = append(excluded, digest)
		}
		err = ca.InitializeEmptyMTCSQLView(ctx, cfg, &initDB,
			options.initPrincipal, options.servicePrincipal,
			expected, excluded)
	default:
		err = ca.InitializeEmptyMTCLifecycleSQLStore(ctx, cfg,
			ca.MTCLifecycleSQLStore(options.store), &initDB,
			options.initPrincipal, options.servicePrincipal, expected)
	}
	if errors.Is(err, acmeNoSQL.ErrOrderV3Unavailable) {
		return errors.New("ACME order v3 initialization is unavailable in this build")
	}
	if err != nil {
		return errors.New("SQL store initialization failed or is incomplete; inspect durable state before retrying")
	}
	if options.store == "authority" {
		_, err = fmt.Fprintln(output, "Bigfoot CA SQL initializer completed")
	} else {
		_, err = fmt.Fprintf(output,
			"Bigfoot CA SQL initializer completed for %s\n", options.store)
	}
	return err
}

func run(args []string) error {
	return runWithOutput(context.Background(), args, os.Stdout)
}

func main() {
	if handled, err := maintenancecli.PrintInfo(os.Args[1:], "bigfoot-sql-init",
		Version, BuildTime,
		"Usage: bigfoot-sql-init --config CA.json --init-db-config DB.json --store STORE [--inspect-target | --inspect-domain-id | --offline-confirmed [--enable-exclusive-admin] --init-principal NAME --service-principal NAME --expected-target-sha256 SHA256]", os.Stdout); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if err := runWithOutput(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
