// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/poprepair"
	"github.com/smallstep/nosql"
)

func TestK04RepairProcessKillChild(t *testing.T) {
	directory := os.Getenv("BIGFOOT_TEST_POP_REPAIR_DIR")
	if directory == "" {
		t.Skip("helper process")
	}
	driver := os.Getenv("BIGFOOT_TEST_POP_REPAIR_DRIVER")
	store, authorityStore := openK04OfflinePair(t, driver, directory)
	session, err := poprepair.Start(store, authorityStore.DB,
		authorityStore, driver,
		filepath.Join(directory, "acme.db"),
		filepath.Join(directory, "authority.db"),
		filepath.Join(directory, "backup-first"), 4, 4, 32<<10)
	if err != nil {
		t.Fatal(err)
	}
	a := openK04RecoveryAuthority(t, authorityStore)
	marker := readK04Marker(t, filepath.Join(directory, "phase.json"))
	diagnosis, err := session.Diagnose(context.Background(), marker.OrderID,
		time.Now())
	if err != nil || diagnosis.State.Action != "recover-signed" ||
		diagnosis.State.AuthorityStored {
		t.Fatalf("pre-repair diagnosis: %+v, %v", diagnosis, err)
	}
	confirm := func(ctx context.Context, provisionerID string,
		chain []*x509.Certificate,
	) error {
		if err := a.ConfirmKEMPoPStored(ctx, provisionerID, chain); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(directory, "repair-phase.json"),
			[]byte(`{"phase":"authority-stored"}`), 0600); err != nil {
			return err
		}
		select {}
	}
	if err := session.Apply(context.Background(), marker.OrderID,
		diagnosis.Confirmation, time.Now(), confirm); err != nil {
		t.Fatal(err)
	}
	t.Fatal("repair child completed without reaching the authority boundary")
}

func TestK04InterruptedOfflineRepairResumesWithNewSession(t *testing.T) {
	for _, driver := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(driver, func(t *testing.T) {
			directory := t.TempDir()
			maintenancetest.PrivateDirectory(t, directory)
			first := exec.Command(os.Args[0],
				"-test.run=^TestK04ProcessKillChild$", "-test.count=1")
			first.Env = append(os.Environ(),
				"BIGFOOT_TEST_POP_CRASH_DIR="+directory,
				"BIGFOOT_TEST_POP_CRASH_DRIVER="+driver,
				"BIGFOOT_TEST_POP_CRASH_PHASE=signed")
			runK04ChildUntilMarker(t, first,
				filepath.Join(directory, "phase.json"))
			marker := readK04Marker(t, filepath.Join(directory, "phase.json"))
			if marker.Phase != "signed" || marker.Serial == "" {
				t.Fatal("signed issuance boundary was not reached")
			}
			second := exec.Command(os.Args[0],
				"-test.run=^TestK04RepairProcessKillChild$", "-test.count=1")
			second.Env = append(os.Environ(),
				"BIGFOOT_TEST_POP_REPAIR_DIR="+directory,
				"BIGFOOT_TEST_POP_REPAIR_DRIVER="+driver)
			runK04ChildUntilMarker(t, second,
				filepath.Join(directory, "repair-phase.json"))
			verifyK04CrashOutcome(t, driver, "repair-after-authority",
				directory, marker)
		})
	}
}

func runK04ChildUntilMarker(t *testing.T, command *exec.Cmd,
	markerPath string,
) {
	t.Helper()
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- command.Wait() }()
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case err := <-finished:
			t.Fatalf("child exited before %s: %v; %s",
				markerPath, err, output.String())
		case <-deadline.C:
			_ = command.Process.Kill()
			<-finished
			t.Fatalf("child missed %s: %s", markerPath, output.String())
		case <-poll.C:
			if _, err := os.Stat(markerPath); err == nil {
				if err := command.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				if err := <-finished; err == nil {
					t.Fatal("child exited cleanly")
				}
				return
			}
		}
	}
}

func readK04Marker(t *testing.T, path string) k04CrashMarker {
	t.Helper()
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var marker k04CrashMarker
	if err := json.Unmarshal(encoded, &marker); err != nil {
		t.Fatal(err)
	}
	return marker
}

func openK04OfflinePair(t *testing.T, driver, directory string) (
	nosql.DB, *db.DB,
) {
	t.Helper()
	var options []nosql.Option
	if driver != "bbolt" {
		options = append(options,
			nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	}
	store, err := nosql.New(driver, filepath.Join(directory, "acme.db"),
		options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := &db.Config{Type: driver,
		DataSource: filepath.Join(directory, "authority.db")}
	if driver != "bbolt" {
		cfg.BadgerFileLoadingMode = nosql.BadgerFileIO
	}
	opened, err := db.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = opened.Shutdown() })
	return store, opened.(*db.DB)
}

func openK04RecoveryAuthority(t *testing.T, store *db.DB) *authority.Authority {
	t.Helper()
	cfg, err := config.LoadConfiguration("../../ca/testdata/ca.json")
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := filepath.Abs("../../ca/testdata/secrets")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Root = []string{filepath.Join(secrets, "root_ca.crt")}
	cfg.IntermediateCert = filepath.Join(secrets, "intermediate_ca.crt")
	cfg.IntermediateKey = filepath.Join(secrets, "intermediate_ca_key")
	cfg.FederatedRoots = []string{filepath.Join(secrets, "federated_ca.crt")}
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners,
		&provisioner.ACME{Name: "pop-acme", Type: "ACME"})
	a, err := authority.New(cfg, authority.WithDatabase(store))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.CloseForReload)
	return a
}
