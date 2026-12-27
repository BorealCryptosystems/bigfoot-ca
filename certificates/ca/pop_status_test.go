// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
)

func TestOfflinePoPStatus(t *testing.T) {
	cfg, ref := populatedPoPStore(t)
	dir := filepath.Dir(cfg.DB.DataSource)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	maintenancetest.PrivateDirectory(t, dir)
	opts := OfflinePoPOptions{CAConfig: filepath.Join(dir, "ca.json")}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		maintenancetest.PrivateFile(t, name)
	}
	save := func() {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		write(opts.CAConfig, raw)
	}
	read := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(cfg.DB.DataSource)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	save()
	before := read()
	ctx := context.Background()
	status, err := ReadOfflinePoPStatus(ctx, opts)
	if err != nil || status.Order != nil || status.Used != 2 || status.Active != 2 || status.PerAccount != 2 || status.Capacity != 2 ||
		status.RetainedIncidents != 0 || status.Reserved != 0 || status.Engaged != 0 {
		t.Fatalf("incorrect aggregate: %v (%+v)", err, status)
	}
	opts.OrderFile = filepath.Join(dir, "order")
	write(opts.OrderFile, []byte(ref+"\n"))
	status, err = ReadOfflinePoPStatus(ctx, opts)
	if err != nil || status.Order == nil || status.Order.AccountUsed != 2 || status.Order.Status != "pending" ||
		status.Order.AccountStatus != "valid" || status.Order.Phase != "" {
		t.Fatalf("incorrect protected status: %v (%+v)", err, status)
	}
	refused := func() {
		t.Helper()
		if status, err := ReadOfflinePoPStatus(ctx, opts); err == nil || status != nil {
			t.Fatal("unsafe reference, configuration or store accepted")
		}
	}
	if cli := os.Getenv("BIGFOOT_CLI_BIN"); cli != "" {
		run := func(wantSuccess bool) {
			t.Helper()
			var out, diagnostic bytes.Buffer
			cmd := exec.Command(cli, "ca", "acme", "pop", "status", "--ca-config", opts.CAConfig, "--order-file", opts.OrderFile, "--json")
			cmd.Stdout = &out
			cmd.Stderr = &diagnostic
			err := cmd.Run()
			if bytes.Contains(out.Bytes(), []byte(cfg.ACMEPublicURL)) || bytes.Contains(diagnostic.Bytes(), []byte(cfg.ACMEPublicURL)) {
				t.Fatal("private reference disclosed")
			}
			if wantSuccess {
				var result acmeNoSQL.PoPStatus
				if err != nil || json.Unmarshal(out.Bytes(), &result) != nil || result.Order == nil || result.Order.AccountUsed != 2 ||
					result.Order.Status != "pending" || diagnostic.Len() != 0 {
					t.Fatalf("CLI diagnostic failed: exit=%v, stdout=%d bytes, stderr=%d bytes", err, out.Len(), diagnostic.Len())
				}
			} else if err == nil || out.Len() != 0 || !strings.Contains(diagnostic.String(), "POP_REFUSED") {
				t.Fatal("CLI emitted an unverified result or an unclassified error")
			}
		}
		run(true)
		write(opts.OrderFile, []byte(ref+"#"))
		run(false)
		t.Log("compiled CLI validated protected output and silent stdout on refusal")
	}
	for _, invalid := range []string{"", ref + "?", ref + "#", ref + "/", ref + "\n" + ref, strings.Replace(ref, "/acme/", "/acme/%2e%2e/", 1),
		strings.Replace(ref, "pop-reduction-test", "other", 1), strings.Replace(ref, cfg.ACMEPublicURL, "https://other.invalid", 1), ref + "x"} {
		write(opts.OrderFile, []byte(invalid))
		refused()
	}
	write(opts.OrderFile, []byte(ref))
	if runtime.GOOS == "windows" {
		maintenancetest.PublicFile(t, opts.OrderFile)
		refused()
		maintenancetest.PrivateFile(t, opts.OrderFile)
	} else {
		if err := os.Chmod(opts.OrderFile, 0644); err != nil {
			t.Fatal(err)
		}
		refused()
		if err := os.Chmod(opts.OrderFile, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Restoration = "suspended"
	save()
	if _, err := ReadOfflinePoPStatus(ctx, opts); !errors.Is(err, ErrPoPInspectionRefused) {
		t.Fatal("suspended authority accessible")
	}
	cfg.Restoration = ""
	cfg.ACMEPoP.MaxActiveOrders++
	save()
	refused()
	cfg.ACMEPoP.MaxActiveOrders--
	save()
	live, err := db.OpenForRole(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	refused()
	if err := live.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, read()) {
		t.Fatal("inspection changed the bbolt database")
	}
	cfg.DB.DataSource = filepath.Join(dir, "empty.db")
	write(cfg.DB.DataSource, nil)
	save()
	refused()
	if len(read()) != 0 {
		t.Fatal("diagnostic initialized an empty database")
	}
}
