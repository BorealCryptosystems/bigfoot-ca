// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/pem"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/urfave/cli"
)

func testSLHDaemonRealIterations(t *testing.T, caURL, serviceRoot,
	issuerRoot, passwordPath, certPath, keyPath, authorityID,
	provisionerID string,
) {
	t.Helper()
	folder := t.TempDir()
	renewedPath := filepath.Join(folder, "daemon-renewed.crt")
	renewFlags := flag.NewFlagSet("slh-daemon-renew", flag.ContinueOnError)
	renewFlags.Var(new(cli.StringSlice), "expected-eku", "")
	renewFlags.String("password-file", "", "")
	renewFlags.String("ca-url", "", "")
	renewFlags.String("root", "", "")
	renewFlags.String("ca-root", "", "")
	renewFlags.String("authority-id", "", "")
	renewFlags.String("provisioner-id", "", "")
	renewFlags.String("out", "", "")
	renewFlags.String("renew-period", "", "")
	renewFlags.String("expires-in", "", "")
	renewFlags.Bool("daemon", false, "")
	renewFlags.Bool("force", false, "")
	if err := renewFlags.Parse([]string{
		"--password-file=" + passwordPath,
		"--ca-url=" + caURL,
		"--root=" + serviceRoot,
		"--ca-root=" + issuerRoot,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + provisionerID,
		"--out=" + renewedPath,
		"--renew-period=1h", "--daemon", "--force",
	}); err != nil {
		t.Fatal(err)
	}
	renewContext := cli.NewContext(cli.NewApp(), renewFlags, nil)
	if _, _, _, err := slhDaemonSchedule(renewContext, certPath,
		"renew-period", utils.DefaultSLHMaxBytes); err != nil {
		t.Fatalf("renew daemon schedule rejected: %v", err)
	}
	for _, invalid := range []struct {
		period    string
		expiresIn string
	}{
		{period: "0s"},
		{period: "100000h"},
		{period: "1h", expiresIn: "1h"},
	} {
		set := flag.NewFlagSet("slh-daemon-invalid", flag.ContinueOnError)
		set.String("renew-period", "", "")
		set.String("expires-in", "", "")
		if err := set.Set("renew-period", invalid.period); err != nil {
			t.Fatal(err)
		}
		if invalid.expiresIn != "" {
			if err := set.Set("expires-in", invalid.expiresIn); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, _, err := slhDaemonSchedule(
			cli.NewContext(cli.NewApp(), set, nil), certPath,
			"renew-period", utils.DefaultSLHMaxBytes); err == nil {
			t.Fatalf("invalid daemon schedule accepted: %+v", invalid)
		}
	}
	testSLHRealDaemonOperation(t, func(after func() error) error {
		return slhRenewOnce(renewContext, certPath, keyPath,
			utils.DefaultSLHMaxBytes, after)
	}, renewedPath)

	rekeyedPath := filepath.Join(folder, "daemon-rekeyed.crt")
	rekeyedKeyPath := filepath.Join(folder, "daemon-rekeyed.key")
	rekeyFlags := flag.NewFlagSet("slh-daemon-rekey", flag.ContinueOnError)
	rekeyFlags.Var(new(cli.StringSlice), "expected-eku", "")
	rekeyFlags.String("password-file", "", "")
	rekeyFlags.String("ca-url", "", "")
	rekeyFlags.String("root", "", "")
	rekeyFlags.String("ca-root", "", "")
	rekeyFlags.String("authority-id", "", "")
	rekeyFlags.String("provisioner-id", "", "")
	rekeyFlags.String("out-cert", "", "")
	rekeyFlags.String("out-key", "", "")
	rekeyFlags.String("rekey-period", "", "")
	rekeyFlags.Bool("daemon", false, "")
	rekeyFlags.Bool("force", false, "")
	if err := rekeyFlags.Parse([]string{
		"--password-file=" + passwordPath,
		"--ca-url=" + caURL,
		"--root=" + serviceRoot,
		"--ca-root=" + issuerRoot,
		"--authority-id=" + authorityID,
		"--provisioner-id=" + provisionerID,
		"--out-cert=" + rekeyedPath,
		"--out-key=" + rekeyedKeyPath,
		"--rekey-period=1h", "--daemon", "--force",
	}); err != nil {
		t.Fatal(err)
	}
	rekeyContext := cli.NewContext(cli.NewApp(), rekeyFlags, nil)
	if _, _, _, err := slhDaemonSchedule(rekeyContext, certPath,
		"rekey-period", utils.DefaultSLHMaxBytes); err != nil {
		t.Fatalf("rekey daemon schedule rejected: %v", err)
	}
	testSLHRealDaemonOperation(t, func(after func() error) error {
		return slhRekeyOnce(rekeyContext, certPath, keyPath,
			utils.DefaultSLHMaxBytes, after)
	}, rekeyedPath)
	keyPEM, err := os.ReadFile(rekeyedKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	block, trailing := pem.Decode(keyPEM)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" || len(trailing) != 0 {
		t.Fatal("daemon rekey did not write exactly one encrypted key")
	}
}

func testSLHRealDaemonOperation(t *testing.T,
	operation func(after func() error) error, outputPath string,
) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	callbackCount := 0
	var operationError error
	done := make(chan error, 1)
	go func() {
		done <- runSLHDaemon(ctx, 0, func() (time.Duration, error) {
			operationError = operation(func() error {
				callbackCount++
				cancel()
				return nil
			})
			if operationError != nil {
				cancel()
				return 0, operationError
			}
			return time.Hour, nil
		})
	}()
	// The HTTP client already has a 30-second timeout; this bound includes
	// local signing and file verification before the daemon goroutine exits.
	select {
	case err := <-done:
		if err != nil || operationError != nil || callbackCount != 1 {
			t.Fatalf("real daemon iteration: daemon=%v operation=%v callbacks=%d",
				err, operationError, callbackCount)
		}
	case <-time.After(45 * time.Second):
		cancel()
		t.Fatal("real daemon iteration exceeded the supervision bound")
	}
	if _, err := os.Stat(outputPath); err != nil {
		t.Fatalf("daemon output missing after callback: %v", err)
	}
}
