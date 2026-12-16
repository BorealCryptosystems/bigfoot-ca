// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package completion

import (
	"strings"
	"testing"
)

func TestCompletionRegistersOnlyBigfoot(t *testing.T) {
	cases := []struct {
		name   string
		script string
		want   string
		old    string
	}{
		{"bash", bash, "_bigfoot_cli_bash_autocomplete bigfoot", "_step_cli_bash_autocomplete step"},
		{"zsh", zsh, "compdef _bigfoot bigfoot", "compdef _step step"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(tc.script, tc.want) {
				t.Fatalf("missing Bigfoot registration %q", tc.want)
			}
			if strings.Contains(tc.script, tc.old) {
				t.Fatalf("unexpected Smallstep registration %q", tc.old)
			}
		})
	}
}
