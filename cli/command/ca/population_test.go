// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func populationCLIApp(t *testing.T, output *bytes.Buffer) *cli.App {
	t.Helper()
	app := cli.NewApp()
	app.Writer = output
	app.ErrWriter = output
	for _, c := range command.Retrieve() {
		if c.Name == "ca" {
			app.Commands = cli.Commands{c}
		}
	}
	require.Len(t, app.Commands, 1)
	return app
}

func TestPopulationCommands(t *testing.T) {
	for _, path := range []string{
		"group create", "group list", "group show", "group update", "group rename",
		"group clone", "group disable", "group enable", "group archive", "group delete",
		"group search", "group history", "group move", "group split", "group merge",
		"group plan list", "group plan show", "group plan approve", "group plan apply",
		"policy show", "policy timeline", "policy evaluate", "policy audit", "policy set",
		"policy clear", "policy remove-profile", "policy restriction list",
		"policy restriction set", "policy restriction remove", "policy exception list",
		"policy exception set", "policy exception revoke", "crypto summary", "crypto inventory", "crypto impact",
		"issuer plan", "policy authority", "policy provisioner", "policy acme",
	} {
		t.Run(path, func(t *testing.T) {
			var output bytes.Buffer
			app := populationCLIApp(t, &output)
			cmd := &app.Commands[0]
			for _, name := range strings.Fields(path) {
				next := cmd.Subcommands
				cmd = nil
				for i := range next {
					if next[i].Name == name {
						require.Nil(t, cmd, "duplicate command")
						cmd = &next[i]
					}
				}
				require.NotNil(t, cmd)
			}
			if len(cmd.Subcommands) == 0 {
				seen := map[string]bool{}
				for _, f := range cmd.Flags {
					require.False(t, seen[f.GetName()])
					seen[f.GetName()] = true
				}
				require.True(t, seen["ca-url"] && seen["admin-cert"] && seen["admin-key"])
				if path != "issuer plan" {
					require.True(t, seen["json"])
				}
			}
		})
	}
}

func TestPopulationCommandValidation(t *testing.T) {
	const reason = "restricted key"
	fp := strings.Repeat("a", 64)
	in, err := populationInput("group.create", "applications", nil, false)
	require.NoError(t, err)
	require.Equal(t, "applications", in.Name)
	require.False(t, in.Activate)
	in, err = populationInput("group.split", "", map[string]string{
		"from": "production", "to": "transition", "key-algorithm": "RSA", "key-size": "2048", "reason": reason,
	}, false)
	require.NoError(t, err)
	require.Equal(t, `family = "RSA" AND bits = 2048`, in.Select.Expression)
	in, err = populationInput("group.merge", "", map[string]string{"from": "a,b", "to": "c", "reason": reason}, false)
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, in.Groups)
	require.Empty(t, in.From)
	in, err = populationInput("policy.evaluate", "", map[string]string{
		"at": "2029-04-01T02:00:00+02:00", "operation": "renew", "group": "applications", "thumbprint": fp,
	}, false)
	require.NoError(t, err)
	require.Equal(t, "2029-04-01T00:00:00Z", in.At.Format(time.RFC3339))
	require.Equal(t, decision.Renew, in.Operation)
	in, err = populationInput("plan.approve", "", map[string]string{"fingerprint": fp}, false)
	require.NoError(t, err)
	require.Equal(t, fp, in.Fingerprint)
	require.False(t, in.Activate)
	for _, args := range [][]string{
		{"group", "list", "--format=pdf"},
		{"group", "list", "--format=table", "--json"},
		{"crypto", "impact", "--format=html", "--format=csv"},
		{"policy", "audit", "--format="},
		{"group", "create", "all"},
		{"group", "create", "first", "second"},
		{"group", "move", "--thumbprint", fp, "--to", "a"},
		{"group", "move", "--thumbprint", fp, "--filter", `group = "b"`, "--reason", reason, "--to", "c"},
		{"group", "merge", "--from", "a,a", "--to", "c", "--reason", reason},
		{"group", "show", "a", "--limit", "0"},
		{"group", "split", "--from", "a", "--to", "b", "--key-size", "2048", "--reason", reason},
		{"group", "plan", "approve", "--fingerprint", fp, "--fingerprint", fp},
		{"group", "plan", "apply", "--fingerprint", "wrong"},
		{"policy", "evaluate", "--group", "a", "--thumbprint", fp, "--operation", "revoke"},
		{"policy", "show", "--group", "a", "--at", "2029-04-01"},
		{"policy", "show", "--group", "a", "--group", "b"},
		{"policy", "remove-profile", "--groups", "a,a", "--algorithm", "ECDSA-P256", "--reason", reason},
	} {
		t.Run(strings.Join(args[:2], "-"), func(t *testing.T) {
			var output bytes.Buffer
			app := populationCLIApp(t, &output)
			err := app.Run(append([]string{"bigfoot", "ca"}, args...))
			require.Error(t, err)
			require.NotContains(t, err.Error(), "ca-url")
			require.Empty(t, output.String())
		})
	}
	path := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	_, err = populationInput("group.search", "", map[string]string{"input": path}, false)
	require.Error(t, err)
	_, err = populationInput("policy.audit", "", map[string]string{"at": "2029-04-01T02:00:00+24:00"}, false)
	require.Error(t, err)
	groupID := uuid.NewString()
	in, err = populationInput("group.show", groupID, nil, false)
	require.NoError(t, err)
	require.Equal(t, groupID, in.Group)
	_, err = populationInput("group.create", groupID, nil, false)
	require.Error(t, err)
	for _, raw := range []string{
		`{"group":"a","Group":"b"}`,
		`{"windows":[{"maxSeconds":0}]}`,
		`{"window":[]}`,
		`{"group":"secret-marker"}{}`,
	} {
		require.NoError(t, os.WriteFile(path, []byte(raw), 0600))
		_, err := populationInput("policy.set", "", map[string]string{"group": "alpha", "file": path, "reason": reason}, false)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret-marker")
	}
}

func TestPopulationOutput(t *testing.T) {
	id := uuid.New()
	view := &authority.PopulationView{
		Action: "group.create", Fingerprint: strings.Repeat("d", 64), Authority: uuid.New(), At: time.Unix(1, 0).UTC(),
		Groups: []registry.CertificateGroup{{ID: id, Name: "applications", State: registry.GroupActive}},
		Counts: map[string]int{id.String(): 42}, Summary: &decision.ExposureSummary{Total: 42, Exposed: 1, Indeterminate: true},
	}
	var output bytes.Buffer
	require.NoError(t, writePopulation(&output, view, "", authority.PopulationRequest{}))
	require.Contains(t, output.String(), "Prepared for review")
	require.Contains(t, output.String(), "42 members")
	require.Contains(t, output.String(), "Incomplete inventory")
	output.Reset()
	require.NoError(t, writePopulation(&output, view, "json", authority.PopulationRequest{}))
	var got authority.PopulationView
	require.NoError(t, json.Unmarshal(output.Bytes(), &got))
	require.Equal(t, view, &got)
}
