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
	"path/filepath"
	"runtime"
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

const maxIndexDBConfigBytes = 1 << 20
const maxIndexWriterPrincipals = 1024

type writerPrincipals []string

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
	configPath := flags.String("config", "", "existing CA configuration")
	dbPath := flags.String("maintenance-db-config", "",
		"owner-only JSON file for separate SQL maintenance identity")
	principal := flags.String("maintenance-principal", "",
		"SQL login used by the maintenance connection")
	var writers writerPrincipals
	flags.Var(&writers, "writer-principal",
		"disabled CA SQL login; repeat for every writer")
	offline := flags.Bool("offline-confirmed", false,
		"confirm all CA writers stopped and consistent backup exists")
	repair := flags.Bool("repair", false,
		"insert only proven missing compact index entries")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		*configPath == "" || !*offline {
		return errors.New("invalid index audit arguments or missing offline confirmation")
	}
	cfg, err := loadOwnerOnlyCAConfig(*configPath)
	if err != nil {
		return err
	}
	var maintenance *ca.V3IndexSQLMaintenance
	if *dbPath != "" || *principal != "" || len(writers) != 0 {
		if *dbPath == "" || *principal == "" ||
			len(*principal) > 288 ||
			strings.IndexFunc(*principal, unicode.IsControl) >= 0 ||
			len(writers) == 0 {
			return errors.New("SQL maintenance identity and writer inventory are required")
		}
		seen := make(map[string]struct{}, len(writers))
		for _, writer := range writers {
			if writer == *principal {
				return errors.New("maintenance identity cannot be a CA writer")
			}
			if _, duplicate := seen[writer]; duplicate {
				return errors.New("duplicate writer principal")
			}
			seen[writer] = struct{}{}
		}
		maintenanceDB, err := readOwnerOnlyMaintenanceDB(*dbPath)
		if err != nil {
			return err
		}
		maintenance = &ca.V3IndexSQLMaintenance{
			Database:         &maintenanceDB,
			Principal:        *principal,
			WriterPrincipals: writers,
		}
	}
	err = ca.AuditOrderV3CompactIndexOffline(ctx, cfg, *repair, maintenance)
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

func checkOwnerOnlyFile(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("configuration path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || runtime.GOOS == "windows" &&
		!strings.EqualFold(filepath.Clean(path), filepath.Clean(resolved)) ||
		runtime.GOOS != "windows" &&
			filepath.Clean(path) != filepath.Clean(resolved) {
		return nil, errors.New("configuration path cannot contain a symbolic link")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() ||
		runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("configuration must be a regular owner-only file")
	}
	return info, nil
}

func loadOwnerOnlyCAConfig(path string) (*config.Config, error) {
	before, err := checkOwnerOnlyFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := config.LoadConfiguration(path)
	if err != nil {
		return nil, errors.New("cannot load CA configuration")
	}
	after, err := checkOwnerOnlyFile(path)
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.New("CA configuration changed while loading")
	}
	return cfg, nil
}

func readOwnerOnlyMaintenanceDB(path string) (db.Config, error) {
	var empty db.Config
	before, err := checkOwnerOnlyFile(path)
	if err != nil {
		return empty, err
	}
	f, err := os.Open(path)
	if err != nil {
		return empty, errors.New("cannot open maintenance DB configuration")
	}
	opened, statErr := f.Stat()
	if statErr != nil || !os.SameFile(before, opened) {
		_ = f.Close()
		return empty, errors.New("maintenance DB configuration changed before reading")
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxIndexDBConfigBytes+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(raw) > maxIndexDBConfigBytes {
		return empty, errors.New("maintenance DB configuration exceeds its read bound")
	}
	after, err := checkOwnerOnlyFile(path)
	if err != nil || !os.SameFile(before, after) {
		return empty, errors.New("maintenance DB configuration changed while reading")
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
