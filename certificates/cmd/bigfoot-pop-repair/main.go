// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Command bigfoot-pop-repair repairs one interrupted ACME ML-KEM PoP order
// while the CA is stopped. It never starts a network listener.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	cas "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	_ "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancecli"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/poprepair"
	_ "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/smallstep/nosql"
)

var Version = "N/A"
var BuildTime = "N/A"

type options struct {
	configPath   string
	orderID      string
	backupPath   string
	reportPath   string
	operator     string
	passwordPath string
}

func parseOptions(args []string) (options, error) {
	var o options
	flags := flag.NewFlagSet("bigfoot-pop-repair", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.configPath, "config", "", "Bigfoot CA configuration")
	flags.StringVar(&o.orderID, "order", "", "ACME order ID")
	flags.StringVar(&o.backupPath, "backup", "", "new backup directory")
	flags.StringVar(&o.reportPath, "report", "", "new protected intervention report")
	flags.StringVar(&o.operator, "operator", "", "operator identity for the report")
	flags.StringVar(&o.passwordPath, "password-file", "", "optional issuer key password")
	if err := flags.Parse(args); err != nil {
		return o, err
	}
	if flags.NArg() != 0 || o.configPath == "" || o.orderID == "" ||
		o.backupPath == "" || o.reportPath == "" ||
		strings.TrimSpace(o.operator) == "" ||
		strings.ContainsAny(o.orderID, "\r\n\t") {
		return o, errors.New("config, order, backup, report and operator are required")
	}
	return o, nil
}

func main() {
	if handled, err := maintenancecli.PrintInfo(os.Args[1:], "bigfoot-pop-repair",
		Version, BuildTime,
		"Usage: bigfoot-pop-repair --config CA.json --order ID --backup DIR --report FILE --operator NAME [--password-file FILE] (interactive terminal required for repair)", os.Stdout); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "an interactive terminal is required")
		os.Exit(2)
	}
	if err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, input io.Reader, output io.Writer) (resultErr error) {
	if ctx == nil {
		return errors.New("offline PoP repair requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	o, err := parseOptions(args)
	if err != nil {
		return err
	}
	o, err = absoluteOptionPaths(o)
	if err != nil {
		return err
	}
	cfg, err := maintenancecli.LoadOwnerOnlyCAConfig(o.configPath)
	if err != nil {
		return errors.New("cannot load private CA configuration")
	}
	if _, err := maintenancecli.PrivateOutputParent(o.backupPath); err != nil {
		return errors.New("backup destination parent is not private")
	}
	reportParent, err := maintenancecli.PrivateOutputParent(o.reportPath)
	if err != nil {
		return errors.New("report destination parent is not private")
	}
	if cfg.ACMEPoP == nil || cfg.ACMEPoP.Validate() != nil || cfg.DB == nil || cfg.AuthorityConfig == nil ||
		!cfg.AuthorityConfig.Options.Is(cas.SoftCAS) ||
		cfg.DB.ValueDir != "" || cfg.DB.Database != "" ||
		nosql.ValidateLocalMaintenance(cfg.DB.Type, cfg.DB.BadgerFileLoadingMode) != nil {
		return errors.New("offline PoP repair requires a qualified local CA configuration")
	}
	if cfg.KMS != nil {
		kmsType, err := cfg.KMS.GetType()
		if err != nil || string(kmsType) != "softkms" {
			return errors.New("offline PoP repair requires a local software KMS")
		}
	}
	dbPath, err := filepath.Abs(cfg.DB.DataSource)
	if err != nil {
		return err
	}
	dbParent, err := checkLocalPoPStorePath(dbPath)
	if err != nil {
		return err
	}
	before, err := nosql.InspectLocalStore(cfg.DB.Type, dbPath, "")
	if err != nil {
		return errors.New("existing local authority store is unavailable")
	}
	localConfig := *cfg.DB
	localConfig.DataSource = dbPath
	authorityStore, err := authoritydb.OpenForRole(&localConfig)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, authorityStore.Shutdown()) }()
	store := authorityStore.DB
	after, inspectErr := nosql.InspectLocalStore(cfg.DB.Type, dbPath, "")
	if inspectErr != nil || !os.SameFile(before, after) ||
		!maintenancecli.SamePrivateOutputParent(dbPath, dbParent) {
		return errors.New("CA database path changed during open")
	}
	if err := ca.CheckKEMStore(authorityStore, cfg); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	session, err := poprepair.Start(store, store, authorityStore,
		cfg.DB.Type, dbPath, dbPath, o.backupPath,
		cfg.ACMEPoP.MaxActiveOrders,
		cfg.ACMEPoP.MaxActivePerAccount,
		cfg.ACMEPoP.MaxStoredOrderBytes)
	if err != nil {
		return err
	}
	diagnosis, err := session.Diagnose(ctx, o.orderID, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(output, "order: %s\nphase: %s\naction: %s\nstate SHA-256: %s\nconfirmation: %s\nbackup: %s\n",
		o.orderID, diagnosis.State.Phase, diagnosis.State.Action,
		hex.EncodeToString(diagnosis.State.StateHash[:]),
		diagnosis.Confirmation, o.backupPath)
	if diagnosis.State.Action == "conserve" {
		return errors.New("the diagnosed state permits no automatic repair")
	}
	fmt.Fprint(output, "Type the confirmation digest to apply this one action: ")
	line, err := bufio.NewReader(io.LimitReader(input, 256)).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != diagnosis.Confirmation {
		return errors.New("confirmation was not given or did not match")
	}
	report, err := os.OpenFile(o.reportPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, report.Close()) }()
	if !maintenancecli.PrivateOpenFile(report) ||
		!maintenancecli.SamePrivateOutputParent(o.reportPath, reportParent) {
		return errors.New("intervention report is not private")
	}
	write := func(result string) error {
		entry := struct {
			Time      time.Time `json:"time"`
			Operator  string    `json:"operator"`
			OrderID   string    `json:"orderID"`
			Action    string    `json:"action"`
			StateHash string    `json:"stateSHA256"`
			Backup    string    `json:"backup"`
			Result    string    `json:"result"`
		}{time.Now().UTC(), o.operator, o.orderID,
			diagnosis.State.Action,
			hex.EncodeToString(diagnosis.State.StateHash[:]),
			o.backupPath, result}
		if err := json.NewEncoder(report).Encode(entry); err != nil {
			return err
		}
		return report.Sync()
	}
	if err := write("intent"); err != nil {
		return err
	}
	var confirm func(context.Context, string, []*x509.Certificate) error
	if diagnosis.State.Action == "recover-signed" {
		password, err := readPassword(o.passwordPath)
		if err != nil {
			return err
		}
		defer clear(password)
		options := []authority.Option{authority.WithDatabase(authorityStore)}
		if len(password) != 0 {
			options = append(options, authority.WithPassword(password))
		}
		a, err := authority.New(cfg, options...)
		if err != nil {
			return err
		}
		defer a.CloseForReload()
		if !a.KEMPoPRecoveryAvailable() {
			return errors.New("local ML-KEM authority recovery is unavailable")
		}
		confirm = a.ConfirmKEMPoPStored
	}
	if err := session.Apply(ctx, o.orderID, diagnosis.Confirmation,
		time.Now(), confirm); err != nil {
		_ = write("outcome-uncertain")
		return err
	}
	if err := write("completed"); err != nil {
		return errors.New("repair completed, but the intervention report is incomplete")
	}
	fmt.Fprintln(output, "repair completed; verify the order before restarting the CA")
	return nil
}

func absoluteOptionPaths(o options) (options, error) {
	var err error
	if o.configPath, err = filepath.Abs(o.configPath); err != nil {
		return options{}, errors.New("cannot resolve CA configuration path")
	}
	if o.backupPath, err = filepath.Abs(o.backupPath); err != nil {
		return options{}, errors.New("cannot resolve backup path")
	}
	if o.reportPath, err = filepath.Abs(o.reportPath); err != nil {
		return options{}, errors.New("cannot resolve report path")
	}
	if o.passwordPath != "" {
		if o.passwordPath, err = filepath.Abs(o.passwordPath); err != nil {
			return options{}, errors.New("cannot resolve password file path")
		}
	}
	return o, nil
}

func checkLocalPoPStorePath(path string) (os.FileInfo, error) {
	parent, err := maintenancecli.PrivateOutputParent(path)
	if err != nil {
		return nil, errors.New("CA database parent is not private")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() && !info.IsDir() {
		return nil, errors.New("CA database path is absent or is not a regular local store")
	}
	return parent, nil
}

func readPassword(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("password file path is unavailable")
	}
	data, err := maintenancecli.ReadOwnerOnlyFile(path, 4096)
	if err != nil || len(data) == 0 {
		return nil, errors.New("password file is empty, oversized or unreadable")
	}
	password := bytes.Clone(bytes.TrimSpace(data))
	clear(data)
	if len(password) == 0 {
		return nil, errors.New("password file is empty, oversized or unreadable")
	}
	return password, nil
}

func clear(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
