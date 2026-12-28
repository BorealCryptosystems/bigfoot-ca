// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"io"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func TestIssuerCommandRefusals(t *testing.T) {
	require.Contains(t, issuerCommand().Description, "ca revoke --reasonCode KeyCompromise")
	for _, command := range issuerCommand().Subcommands {
		require.NotEqual(t, "compromise", command.Name)
	}
	id := uuid.NewString()
	for _, args := range [][]string{
		{"current", "--generation="},
		{"current", "--generation=" + id, "--generation=" + id},
		{"current", "--generation=", "--generation=" + id},
		{"current", "--generation=../bad"},
		{"current", "unexpected"},
		{"validate"}, {"activate"}, {"impacts"}, {"status"},
		{"validate", "--authority=" + id, "--epoch=01", "--expected-revision=1", "--candidate=" + strings.Repeat("ab", 32)},
		{"status", "--issuance-id=bad"},
		{"impacts", "--issuance-id=" + id, "--cursor=" + strings.Repeat("x", 4097)},
	} {
		t.Run(strings.Join(args, " ")[:min(len(strings.Join(args, " ")), 100)], func(t *testing.T) {
			app := cli.NewApp()
			app.Writer, app.ErrWriter = io.Discard, io.Discard
			app.Commands = []cli.Command{issuerCommand()}
			err := app.Run(append([]string{"test", "issuer"}, args...))
			require.Error(t, err)
			require.NotContains(t, err.Error(), "--ca-url")
			require.NotContains(t, err.Error(), "credential")
		})
	}
}
