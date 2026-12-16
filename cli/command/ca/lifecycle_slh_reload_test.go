// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/urfave/cli"
)

func TestSLHAfterLifecycleOptions(t *testing.T) {
	folder := t.TempDir()
	pidFile := filepath.Join(folder, "pid")
	if err := os.WriteFile(pidFile, []byte("not-a-pid"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		args        []string
		wantError   bool
		runCallback bool
	}{
		{name: "no-callback", args: nil},
		{name: "exec-local-go", args: []string{"--exec=go version"}, runCallback: true},
		{name: "negative-pid", args: []string{"--pid=-1"}, wantError: true},
		{name: "pid-and-file", args: []string{"--pid=1", "--pid-file=" + pidFile}, wantError: true},
		{name: "invalid-file", args: []string{"--pid-file=" + pidFile}, wantError: true},
		{name: "invalid-signal", args: []string{"--signal=-1"}, wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := flag.NewFlagSet(tt.name, flag.ContinueOnError)
			set.Int("pid", 0, "")
			set.String("pid-file", "", "")
			set.Int("signal", 0, "")
			set.String("exec", "", "")
			if err := set.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			callback, err := slhAfterLifecycle(cli.NewContext(cli.NewApp(), set, nil), 1024)
			if (err != nil) != tt.wantError {
				t.Fatalf("callback error = %v, want error %t", err, tt.wantError)
			}
			if !tt.wantError && callback == nil {
				t.Fatal("valid callback is nil")
			}
			if tt.runCallback {
				if err := callback(); err != nil {
					t.Fatalf("local callback failed: %v", err)
				}
			}
		})
	}
}
