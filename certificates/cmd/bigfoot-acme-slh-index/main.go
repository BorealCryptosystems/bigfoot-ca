// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Command bigfoot-acme-slh-index audits the compact SLH processing-result
// index while every CA writer is stopped. It never opens a listener or signer.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
)

var Version = "N/A"
var BuildTime = "N/A"

const maxMaintenanceDBConfigBytes = 1 << 20
const maxWriterPrincipals = 1024

type singleString struct {
	value string
	set   bool
}

func (f *singleString) String() string {
	if f.set {
		return "set"
	}
	return ""
}

func (f *singleString) Set(value string) error {
	if f.set {
		return errors.New("flag may be supplied only once")
	}
	f.value = value
	f.set = true
	return nil
}

type singleBool struct {
	value bool
	set   bool
}

func (f *singleBool) String() string   { return strconv.FormatBool(f.value) }
func (f *singleBool) IsBoolFlag() bool { return true }

func (f *singleBool) Set(value string) error {
	if f.set {
		return errors.New("flag may be supplied only once")
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return errors.New("flag must be a boolean")
	}
	f.value = parsed
	f.set = true
	return nil
}

type writerPrincipalFlags []string

func (f *writerPrincipalFlags) String() string {
	return fmt.Sprintf("%d supplied", len(*f))
}

func (f *writerPrincipalFlags) Set(value string) error {
	if value == "" || len(value) > 288 ||
		strings.IndexFunc(value, unicode.IsControl) >= 0 ||
		len(*f) >= maxWriterPrincipals {
		return errors.New("writer principal is invalid")
	}
	*f = append(*f, value)
	return nil
}

type options struct {
	configPath              singleString
	maintenanceDBConfigPath singleString
	maintenancePrincipal    singleString
	writerPrincipals        writerPrincipalFlags
	offline                 singleBool
	repair                  singleBool
}

func parseOptions(args []string) (options, error) {
	var out options
	flags := flag.NewFlagSet("bigfoot-acme-slh-index", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Var(&out.configPath, "config", "existing CA configuration")
	flags.Var(&out.maintenanceDBConfigPath, "maintenance-db-config",
		"owner-only JSON file with separate SQL maintenance identity")
	flags.Var(&out.maintenancePrincipal, "maintenance-principal",
		"SQL account used by maintenance connection")
	flags.Var(&out.writerPrincipals, "writer-principal",
		"disabled CA SQL login principal; repeat for every writer")
	flags.Var(&out.offline, "offline-confirmed",
		"confirm all CA writers are stopped and a consistent backup exists")
	flags.Var(&out.repair, "repair",
		"add only missing SLH processing-result index entries")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 ||
		out.configPath.value == "" || !out.offline.value {
		return out, errors.New("invalid SLH index audit arguments or missing offline confirmation")
	}
	return out, nil
}

func noSymbolicLinkComponents(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(path),
			filepath.Clean(resolved))
	}
	return filepath.Clean(path) == filepath.Clean(resolved)
}

func loadValidatedCAConfig(path string) (*config.Config, error) {
	if !noSymbolicLinkComponents(path) {
		return nil, errors.New("CA configuration path must be absolute without symbolic links")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() ||
		runtime.GOOS != "windows" && before.Mode().Perm()&0077 != 0 {
		return nil, errors.New("CA configuration must be a regular owner-only file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open CA configuration")
	}
	opened, statErr := f.Stat()
	closeErr := f.Close()
	if statErr != nil || closeErr != nil ||
		!opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, errors.New("CA configuration changed before loading")
	}
	cfg, err := config.LoadConfiguration(path)
	if err != nil {
		return nil, errors.New("cannot load CA configuration")
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() ||
		!os.SameFile(before, after) ||
		runtime.GOOS != "windows" && after.Mode().Perm()&0077 != 0 {
		return nil, errors.New("CA configuration changed while loading")
	}
	return cfg, nil
}

func readMaintenanceDBConfig(path string) (db.Config, error) {
	var empty db.Config
	if !noSymbolicLinkComponents(path) {
		return empty, errors.New("maintenance DB file path must be absolute without symbolic links")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return empty, errors.New("maintenance DB file is unavailable")
	}
	f, err := os.Open(path)
	if err != nil {
		return empty, errors.New("maintenance DB file cannot be opened")
	}
	info, statErr := f.Stat()
	if statErr != nil || !info.Mode().IsRegular() ||
		!os.SameFile(before, info) ||
		runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		_ = f.Close()
		return empty, errors.New("maintenance DB file must be regular and owner-only")
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxMaintenanceDBConfigBytes+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil ||
		len(raw) > maxMaintenanceDBConfigBytes {
		return empty, errors.New("maintenance DB file cannot be read within 1 MiB")
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() ||
		!os.SameFile(before, after) ||
		runtime.GOOS != "windows" && after.Mode().Perm()&0077 != 0 {
		return empty, errors.New("maintenance DB file changed while loading")
	}
	reader := json.NewDecoder(bytes.NewReader(raw))
	first, err := reader.Token()
	if err != nil || first != json.Delim('{') {
		return empty, errors.New("maintenance DB config must be one JSON object")
	}
	seen := make(map[string]struct{})
	for reader.More() {
		field, err := reader.Token()
		name, ok := field.(string)
		if err != nil || !ok {
			return empty, errors.New("maintenance DB config field is invalid")
		}
		canonical := strings.ToLower(name)
		if _, duplicate := seen[canonical]; duplicate {
			return empty, errors.New("duplicate maintenance DB config field")
		}
		seen[canonical] = struct{}{}
		var value json.RawMessage
		if err := reader.Decode(&value); err != nil {
			return empty, errors.New("maintenance DB config value is invalid")
		}
	}
	last, err := reader.Token()
	if err != nil || last != json.Delim('}') {
		return empty, errors.New("maintenance DB config object is invalid")
	}
	if _, err := reader.Token(); err != io.EOF {
		return empty, errors.New("extra JSON after maintenance DB config")
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	var result db.Config
	if err := strict.Decode(&result); err != nil ||
		result.Type == "" || result.DataSource == "" ||
		result.Database == "" || result.ValueDir != "" ||
		result.BadgerFileLoadingMode != "" {
		return empty, errors.New("maintenance DB config is invalid")
	}
	return result, nil
}

func run(ctx context.Context, args []string) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("SLH index audit context is unavailable")
	}
	options, err := parseOptions(args)
	if err != nil {
		return err
	}
	cfg, err := loadValidatedCAConfig(options.configPath.value)
	if err != nil {
		return err
	}
	var maintenance *ca.SLHIndexSQLMaintenance
	if options.maintenanceDBConfigPath.set ||
		options.maintenancePrincipal.set || len(options.writerPrincipals) != 0 {
		if options.maintenanceDBConfigPath.value == "" ||
			options.maintenancePrincipal.value == "" ||
			len(options.maintenancePrincipal.value) > 288 ||
			strings.IndexFunc(options.maintenancePrincipal.value,
				unicode.IsControl) >= 0 ||
			len(options.writerPrincipals) == 0 {
			return errors.New("SQL maintenance identity and complete writer inventory are required")
		}
		seen := make(map[string]struct{}, len(options.writerPrincipals))
		for _, principal := range options.writerPrincipals {
			if principal == options.maintenancePrincipal.value {
				return errors.New("maintenance identity cannot be a CA writer")
			}
			if _, duplicate := seen[principal]; duplicate {
				return errors.New("writer principal is duplicated")
			}
			seen[principal] = struct{}{}
		}
		maintenanceDB, err := readMaintenanceDBConfig(
			options.maintenanceDBConfigPath.value)
		if err != nil {
			return err
		}
		maintenance = &ca.SLHIndexSQLMaintenance{
			Database:         &maintenanceDB,
			Principal:        options.maintenancePrincipal.value,
			WriterPrincipals: options.writerPrincipals,
		}
	}
	err = ca.AuditSLHProcessingIndexOffline(ctx, cfg,
		options.repair.value, maintenance)
	if errors.Is(err, acmeNoSQL.ErrOrderV3Unavailable) {
		return errors.New("ACME order v3 is unavailable in this build")
	}
	if err != nil {
		return errors.New("SLH processing index audit failed or is incomplete; inspect durable state before retrying")
	}
	return nil
}

func main() {
	if handled, err := maintenancecli.PrintInfo(os.Args[1:], "bigfoot-acme-slh-index",
		Version, BuildTime,
		"Usage: bigfoot-acme-slh-index --config CA.json --offline-confirmed [--repair] [--maintenance-db-config DB.json --maintenance-principal NAME --writer-principal NAME ...]", os.Stdout); handled {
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
	fmt.Fprintln(os.Stdout, "SLH processing-result index audit completed")
}
