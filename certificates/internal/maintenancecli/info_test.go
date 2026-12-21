// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package maintenancecli

import (
	"bytes"
	"errors"
	"testing"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("output unavailable")
}

func TestPrintInfo(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    string
		handled bool
	}{
		{name: "version", args: []string{"--version"}, want: "tool/v1 (date)\n", handled: true},
		{name: "help", args: []string{"-h"}, want: "usage\n", handled: true},
		{name: "unknown", args: []string{"--repair"}},
		{name: "mixed", args: []string{"--version", "--repair"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			handled, err := PrintInfo(tc.args, "tool", "v1", "date", "usage", &output)
			if err != nil {
				t.Fatal(err)
			}
			if handled != tc.handled {
				t.Fatalf("handled = %t, want %t", handled, tc.handled)
			}
			if got := output.String(); got != tc.want {
				t.Fatalf("output = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPrintInfoOutputFailure(t *testing.T) {
	handled, err := PrintInfo([]string{"--version"}, "tool", "v1", "date", "usage", failingWriter{})
	if !handled || err == nil {
		t.Fatalf("handled = %t, error = %v", handled, err)
	}
}
