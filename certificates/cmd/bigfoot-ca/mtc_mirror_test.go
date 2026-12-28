// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMTCMirrorCommandArguments(t *testing.T) {
	for _, action := range []struct {
		name string
		run  func([]string, *bytes.Buffer) error
	}{
		{name: "prepare", run: func(args []string, out *bytes.Buffer) error { return prepareMTCMirror(t.Context(), args, out) }},
		{name: "change", run: func(args []string, out *bytes.Buffer) error { return changeMTCMirror(t.Context(), args, out) }},
		{name: "read", run: func(args []string, out *bytes.Buffer) error { return readMTCMirrorCheckpoint(t.Context(), args, out) }},
	} {
		t.Run(action.name, func(t *testing.T) {
			for _, args := range [][]string{nil, {"unopened.json"}, {"unopened.json", "next.json"}, {"relative.json", "next.json", "input"}} {
				var output bytes.Buffer
				require.Error(t, action.run(args, &output))
				require.Empty(t, output.String())
			}
		})
	}
}
