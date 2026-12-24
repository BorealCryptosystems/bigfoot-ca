// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func mtcOptionContext(t *testing.T, command cli.Command, args ...string) *cli.Context {
	t.Helper()
	set := flag.NewFlagSet(command.Name, flag.ContinueOnError)
	for _, option := range command.Flags {
		option.Apply(set)
	}
	if err := set.Parse(args); err != nil {
		t.Fatal(err)
	}
	return cli.NewContext(cli.NewApp(), set, nil)
}

func TestMTCOptionApplicability(t *testing.T) {
	private := []string{"distribution-url", "distribution-root", "distribution-client-cert", "distribution-client-key"}
	reader := []string{"trust-state-config", "trust-state-anchor", "distribution-timeout",
		"max-checkpoint-age", "max-future-skew", "max-checkpoint-bytes",
		"max-landmark-bytes", "max-active-landmarks", "max-tile-requests"}
	entry := []string{"max-entry-bundle-bytes"}
	for _, cmd := range []cli.Command{retrieveMTCCommand(), revokeMTCCommand(), verifyMTCCommand()} {
		for _, mode := range []struct {
			name          string
			flags         []string
			reads         bool
			privateReader bool
			public        bool
		}{
			{"private-standalone", nil, false, false, false},
			{"private-relative", []string{"--representation=landmark-relative"}, true, true, false},
			{"public-standalone", []string{"--public"}, true, false, true},
			{"public-relative", []string{"--public", "--representation=landmark-relative"}, true, false, true},
		} {
			// Offline verification has no public reader. Its only distribution
			// inputs are the two local state files for a relative proof.
			if cmd.Name == "verify-mtc" && mode.public {
				continue
			}
			t.Run(cmd.Name+"/"+mode.name, func(t *testing.T) {
				if err := validateMTCDistributionOptions(mtcOptionContext(t, cmd, mode.flags...)); err != nil {
					t.Fatalf("default rejected: %v", err)
				}
				check := func(names []string, allowed bool) {
					t.Helper()
					for _, name := range names {
						args := append(mode.flags, "--"+name+"=1")
						err := validateMTCDistributionOptions(mtcOptionContext(t, cmd, args...))
						if allowed != (err == nil) || err != nil && !strings.Contains(err.Error(), "--"+name) {
							t.Errorf("option %s allowed=%v: %v", name, allowed, err)
						}
					}
				}
				if cmd.Name == "verify-mtc" {
					check([]string{"trust-state-config", "trust-state-anchor"}, mode.reads)
					// The error identifies whether the real action dispatched to
					// policy loading or rejected the state before any file access.
					for _, name := range []string{"trust-state-config", "trust-state-anchor"} {
						args := append(mode.flags, "--"+name+"=unused", "--trust-policy=absent", "certificate")
						err := cli.HandleAction(cmd.Action, mtcOptionContext(t, cmd, args...))
						want := "--" + name
						if mode.reads {
							want = "read MTC trust policy"
						}
						if err == nil || !strings.Contains(err.Error(), want) {
							t.Errorf("expected %q from verify-mtc: %v", want, err)
						}
					}
					return
				}
				check(reader, mode.reads)
				check(private, mode.privateReader)
				check(entry, mode.public)
			})
		}
	}
}

// The deliberately absent policy makes file access before usage validation
// observable. No account key or reachable directory is needed for a refusal.
func TestMTCOptionPreflight(t *testing.T) {
	for _, cmd := range []cli.Command{retrieveMTCCommand(), revokeMTCCommand(), verifyMTCCommand()} {
		args := []string{"directory", "account", "key", "certificate"}
		flags := []string{"--root=missing", "--trust-policy=missing"}
		if cmd.Name == "retrieve-mtc" {
			args = append(args, "output")
		} else if cmd.Name == "verify-mtc" {
			flags = flags[1:]
			args = args[:1]
		}
		for _, name := range []string{"trust-state-config", "trust-state-anchor", "representation"} {
			all := append(append(flags, "--"+name+"="), args...)
			ctx := mtcOptionContext(t, cmd, all...)
			err := cli.HandleAction(cmd.Action, ctx)
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s --%s= did not fail before reading policy: %v", cmd.Name, name, err)
			}
		}
	}
}

func TestMTCOptionLifecycleAndChallenge(t *testing.T) {
	cmd := issueMTCCommand()
	dir := t.TempDir()
	receipt := filepath.Join(dir, "receipt.json")
	for _, args := range [][]string{
		{"--lifecycle-operation="}, {"--previous-certificate="}, {"--previous-key=a"},
		{"--previous-key-password-file="}, {"--trust-policy=a"}, {"--representation=standalone"},
		{"--proof-lifetime=120s"}, {"--max-policy-bytes=100"}, {"--max-previous-key-bytes=1"},
		{"--max-previous-certificate-bytes=1"}, {"--max-proof-bytes=1"}, {"--max-proof-header-bytes=1"},
		{"--trust-state-config="}, {"--distribution-timeout=not-a-duration"},
		{"--lifecycle-operation=renew", "--distribution-url=x"},
		{"--lifecycle-operation=rekey", "--max-tile-requests=1"},
		{"--webroot=path", "--http-listen=:8080"}, {"--webroot="}, {"--standalone=false"},
		{"--standalone", "--webroot=path"},
	} {
		want := validateMTCIssueOptions(mtcOptionContext(t, cmd, args...))
		if want == nil {
			t.Fatalf("ignored flags: %v", args)
		}
		full := append(args, "--root=absent", "directory", "missing-account", "missing-csr", receipt)
		got := cli.HandleAction(cmd.Action, mtcOptionContext(t, cmd, full...))
		if got == nil || got.Error() != want.Error() {
			t.Errorf("issue-mtc %v should reject before CSR/account access: got %v, want %v", args, got, want)
		}
		if _, err := os.Stat(receipt); !os.IsNotExist(err) {
			t.Fatal("refused issuance created or touched the receipt")
		}
	}
	for _, args := range [][]string{
		nil, {"--http-listen=:8080"}, {"--webroot=path"}, {"--lifecycle-operation=renew"},
		{"--lifecycle-operation=rekey", "--representation=landmark-relative", "--distribution-timeout=10s"},
	} {
		if err := validateMTCIssueOptions(mtcOptionContext(t, cmd, args...)); err != nil {
			t.Errorf("applicable flags rejected: %v", err)
		}
	}
}
