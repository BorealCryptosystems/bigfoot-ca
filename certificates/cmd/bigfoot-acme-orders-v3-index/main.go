// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Command bigfoot-acme-orders-v3-index audits the compact account order index
// while every CA writer is stopped. It never opens a listener or signer.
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
	"strconv"
	"strings"
	"syscall"
	"unicode"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
)

var Version = "N/A"
var BuildTime = "N/A"

const maxIndexDBConfigBytes = 1 << 20
const maxIndexWriterPrincipals = 1024

type writerPrincipals []string

type singleString struct {
	value string
	set   bool
}

func (v *singleString) String() string {
	if v.set {
		return "set"
	}
	return ""
}

func (v *singleString) Set(value string) error {
	if v.set {
		return errors.New("flag may be supplied only once")
	}
	v.value = value
	v.set = true
	return nil
}

type singleBool struct {
	value bool
	set   bool
}

func (v *singleBool) String() string   { return strconv.FormatBool(v.value) }
func (v *singleBool) IsBoolFlag() bool { return true }

func (v *singleBool) Set(value string) error {
	if v.set {
		return errors.New("flag may be supplied only once")
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return errors.New("flag must be a boolean")
	}
	v.value = parsed
	v.set = true
	return nil
}

func (p *writerPrincipals) String() string {
	return fmt.Sprintf("%d supplied", len(*p))
}

func (p *writerPrincipals) Set(value string) error {
	if value == "" || len(value) > 288 ||
		strings.IndexFunc(value, unicode.IsControl) >= 0 ||
		len(*p) >= maxIndexWriterPrincipals {
		return errors.New("invalid writer principal")
	}
	*p = append(*p, value)
	return nil
}

func run(ctx context.Context, args []string) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("index audit context is unavailable")
	}
	flags := flag.NewFlagSet("bigfoot-acme-orders-v3-index", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configPath, dbPath, principal singleString
	flags.Var(&configPath, "config", "existing CA configuration")
	flags.Var(&dbPath, "maintenance-db-config",
		"owner-only JSON file for separate SQL maintenance identity")
	flags.Var(&principal, "maintenance-principal",
		"SQL login used by the maintenance connection")
	var writers writerPrincipals
	flags.Var(&writers, "writer-principal",
		"disabled CA SQL login; repeat for every writer")
	var offline, repair singleBool
	flags.Var(&offline, "offline-confirmed",
		"confirm all CA writers stopped and consistent backup exists")
	flags.Var(&repair, "repair",
		"insert only proven missing compact index entries")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		configPath.value == "" || !offline.value {
		return errors.New("invalid index audit arguments or missing offline confirmation")
	}
	cfg, err := maintenancecli.LoadOwnerOnlyCAConfig(configPath.value)
	if err != nil {
		return err
	}
	var maintenance *ca.V3IndexSQLMaintenance
	if dbPath.set || principal.set || len(writers) != 0 {
		if dbPath.value == "" || principal.value == "" ||
			len(principal.value) > 288 ||
			strings.IndexFunc(principal.value, unicode.IsControl) >= 0 ||
			len(writers) == 0 {
			return errors.New("SQL maintenance identity and writer inventory are required")
		}
		seen := make(map[string]struct{}, len(writers))
		for _, writer := range writers {
			if writer == principal.value {
				return errors.New("maintenance identity cannot be a CA writer")
			}
			if _, duplicate := seen[writer]; duplicate {
				return errors.New("duplicate writer principal")
			}
			seen[writer] = struct{}{}
		}
		maintenanceDB, err := readOwnerOnlyMaintenanceDB(dbPath.value)
		if err != nil {
			return err
		}
		maintenance = &ca.V3IndexSQLMaintenance{
			Database:         &maintenanceDB,
			Principal:        principal.value,
			WriterPrincipals: writers,
		}
	}
	err = ca.AuditOrderV3CompactIndexOffline(ctx, cfg, repair.value, maintenance)
	if errors.Is(err, acmeNoSQL.ErrOrderV3Unavailable) {
		return errors.New("ACME order v3 is unavailable in this build")
	}
	if err != nil {
		var issue *acmeNoSQL.OrderV3IndexIssue
		if errors.As(err, &issue) {
			return issue
		}
		return errors.New("ACME order v3 index audit failed or is incomplete; inspect the durable state")
	}
	return nil
}

func readOwnerOnlyMaintenanceDB(path string) (db.Config, error) {
	var empty db.Config
	raw, err := maintenancecli.ReadOwnerOnlyFile(path, maxIndexDBConfigBytes)
	if err != nil {
		return empty, err
	}
	return parseMaintenanceDB(raw)
}

func parseMaintenanceDB(raw []byte) (db.Config, error) {
	var empty db.Config
	reader := json.NewDecoder(bytes.NewReader(raw))
	first, err := reader.Token()
	if err != nil || first != json.Delim('{') {
		return empty, errors.New("maintenance DB configuration must be an object")
	}
	seen := make(map[string]struct{})
	for reader.More() {
		field, err := reader.Token()
		name, ok := field.(string)
		if err != nil || !ok {
			return empty, errors.New("invalid maintenance DB field")
		}
		canonical := strings.ToLower(name)
		if _, duplicate := seen[canonical]; duplicate {
			return empty, errors.New("duplicate maintenance DB field")
		}
		seen[canonical] = struct{}{}
		var value json.RawMessage
		if reader.Decode(&value) != nil {
			return empty, errors.New("invalid maintenance DB value")
		}
	}
	last, err := reader.Token()
	if err != nil || last != json.Delim('}') {
		return empty, errors.New("invalid maintenance DB object")
	}
	if _, err := reader.Token(); err != io.EOF {
		return empty, errors.New("extra data after maintenance DB object")
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	var result db.Config
	if strict.Decode(&result) != nil || result.Type == "" ||
		result.DataSource == "" || result.Database == "" ||
		result.ValueDir != "" || result.BadgerFileLoadingMode != "" {
		return empty, errors.New("invalid maintenance DB configuration")
	}
	return result, nil
}

func main() {
	if handled, err := maintenancecli.PrintInfo(os.Args[1:], "bigfoot-acme-orders-v3-index",
		Version, BuildTime,
		"Usage: bigfoot-acme-orders-v3-index --config CA.json --offline-confirmed [--repair] [--maintenance-db-config DB.json --maintenance-principal NAME --writer-principal NAME ...]", os.Stdout); handled {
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
	fmt.Fprintln(os.Stdout, "ACME order v3 compact index audit completed")
}
