// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	authoritydb "github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/smallstep/nosql"
)

func TestPoPRepairInvalidatesReservedOrder(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			cfg, path, root, _ := maintenanceStoreFixture(t, driver)
			orderID := prepareReservedPoP(t, cfg)
			initial := diagnoseRepairFixture(t, cfg, orderID)
			if initial.Action != "invalidate-reserved" || initial.OrderStatus != acme.StatusProcessing ||
				initial.AuthorityStored || initial.ACMEPublished || initial.Serial == "" {
				t.Fatalf("unexpected interrupted reservation: %+v", initial)
			}
			arguments := func(name string) []string {
				return []string{"--config", path, "--order", orderID,
					"--backup", filepath.Join(root, name), "--report", filepath.Join(root, name+".jsonl"),
					"--operator", "fixture-operator"}
			}
			// A refusal must preserve the complete diagnosed state, not just the
			// order status. It must not create a report claiming intervention.
			if err := runRepairFixtureCommand(t, arguments("refused"), false); err == nil {
				t.Fatal("incorrect confirmation accepted")
			}
			if got := diagnoseRepairFixture(t, cfg, orderID); *got != *initial {
				t.Fatal("refused confirmation changed persisted state")
			}
			if _, err := os.Stat(filepath.Join(root, "refused.jsonl")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refused confirmation created an intervention report")
			}
			if err := runRepairFixtureCommand(t, arguments("accepted"), true); err != nil {
				t.Fatal(err)
			}
			final := diagnoseRepairFixture(t, cfg, orderID)
			if final.Action != "conserve" || final.OrderStatus != acme.StatusInvalid ||
				final.AuthorityStored || final.ACMEPublished || final.Phase != "" {
				t.Fatalf("reservation was not invalidated without issuance: %+v", final)
			}
			backupConfig := *cfg
			backupDB := *cfg.DB
			backupDB.DataSource = filepath.Join(root, "accepted", "acme.db")
			backupConfig.DB = &backupDB
			if got := diagnoseRepairFixture(t, &backupConfig, orderID); *got != *initial {
				t.Fatal("backup does not preserve the complete pre-intervention state")
			}
			verifyRepairReport(t, filepath.Join(root, "accepted.jsonl"), initial)
			if err := runRepairFixtureCommand(t, arguments("repeated"), true); err == nil {
				t.Fatal("terminal reservation repaired a second time")
			}
			if got := diagnoseRepairFixture(t, cfg, orderID); *got != *final {
				t.Fatal("repeated command changed terminal state")
			}
			store, err := authoritydb.OpenForRole(cfg.DB)
			if err != nil {
				t.Fatal(err)
			}
			_, lookupErr := store.GetCertificate(initial.Serial)
			closeErr := store.Shutdown()
			if !nosql.IsErrNotFound(lookupErr) || closeErr != nil {
				t.Fatalf("reserved serial acquired a certificate: %v / %v", lookupErr, closeErr)
			}
		})
	}
}

func diagnoseRepairFixture(t *testing.T, cfg *config.Config, orderID string) *acmedb.OfflinePoPDiagnosis {
	t.Helper()
	store, err := authoritydb.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Shutdown(); err != nil {
			t.Error(err)
		}
	}()
	if err := ca.CheckKEMStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	adapter, err := acmedb.New(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.ConfigurePoP(cfg.ACMEPoP.MaxActiveOrders,
		cfg.ACMEPoP.MaxActivePerAccount, cfg.ACMEPoP.MaxStoredOrderBytes); err != nil {
		t.Fatal(err)
	}
	diagnosis, err := adapter.DiagnoseOfflinePoP(t.Context(), store, orderID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return diagnosis
}

func verifyRepairReport(t *testing.T, path string, state *acmedb.OfflinePoPDiagnosis) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for _, result := range []string{"intent", "completed"} {
		var entry struct {
			OrderID, Operator, Action, Result, StateSHA256 string
		}
		if err := decoder.Decode(&entry); err != nil {
			t.Fatal(err)
		}
		if entry.OrderID != state.OrderID || entry.Operator != "fixture-operator" ||
			entry.Action != state.Action || entry.Result != result ||
			entry.StateSHA256 != hex.EncodeToString(state.StateHash[:]) {
			t.Fatalf("intervention report does not bind the diagnosed action: %+v", entry)
		}
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatal("unexpected extra report entry", err)
	}
}

// This input adapter exercises the same confirmation exchange as an operator;
// it does not substitute any storage, proof or authority implementation.
type repairConfirmationReader struct {
	output *bytes.Buffer
	reader *strings.Reader
	accept bool
}

func (r *repairConfirmationReader) Read(p []byte) (int, error) {
	if r.reader == nil {
		response := "incorrect-confirmation"
		for _, line := range strings.Split(r.output.String(), "\n") {
			if strings.HasPrefix(line, "confirmation: ") && r.accept {
				response = strings.TrimPrefix(line, "confirmation: ")
			}
		}
		r.reader = strings.NewReader(response + "\n")
	}
	return r.reader.Read(p)
}

func runRepairFixtureCommand(t *testing.T, args []string, accept bool) error {
	t.Helper()
	var output bytes.Buffer
	input := &repairConfirmationReader{output: &output, accept: accept}
	if err := run(t.Context(), args, input, &output); err != nil {
		return fmt.Errorf("repair command: %w: %s", err, output.String())
	}
	return nil
}
