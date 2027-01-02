// Copyright 2027 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

// populationCommandRunner reuses a single real admin identity for the whole
// sequence. Each invocation starts a fresh process against the running CA.
func populationCommandRunner(t *testing.T, c issuerAPIClient) func(bool, ...string) []byte {
	t.Helper()
	dir := t.TempDir()
	root, err := filepath.Abs(c.root)
	require.NoError(t, err)
	binary, err := filepath.Abs(c.binary)
	require.NoError(t, err)
	cert := filepath.Join(dir, "admin.pem")
	key := filepath.Join(dir, "admin.key")
	password := filepath.Join(dir, "password")
	var chain bytes.Buffer
	for _, value := range c.credentials.x5cCertStrs {
		der, err := base64.StdEncoding.DecodeString(value)
		require.NoError(t, err)
		require.NoError(t, pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	require.NoError(t, os.WriteFile(cert, chain.Bytes(), 0600))
	secret := []byte(rand.Text())
	t.Cleanup(func() { clear(secret) })
	require.NoError(t, os.WriteFile(password, secret, 0600))
	_, err = pemutil.Serialize(c.credentials.x5cJWK.Key, pemutil.WithPKCS8(true), pemutil.WithPassword(secret), pemutil.ToFile(key, 0600))
	require.NoError(t, err)
	return func(wantSuccess bool, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		opts := append([]string{"ca"}, args...)
		opts = append(opts, "--ca-url="+c.base, "--root="+root, "--admin-cert="+cert, "--admin-key="+key, "--admin-password-file="+password)
		cmd := exec.CommandContext(ctx, binary, opts...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "bigfoot"), "STEPPATH="+filepath.Join(dir, "step"))
		var out, diag bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diag
		before := c.requests.Load()
		err := cmd.Run()
		require.False(t, bytes.Contains(out.Bytes(), secret) || bytes.Contains(diag.Bytes(), secret), "credential leaked")
		require.Equal(t, before+1, c.requests.Load(), "%v: %s", args, diag.Bytes())
		if !wantSuccess {
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit)
			require.Empty(t, out.String())
			require.NotEmpty(t, diag.String())
			return nil
		}
		require.NoError(t, err, "%v: %s", args, diag.Bytes())
		return out.Bytes()
	}
}

func populationJSONRunner(t *testing.T, run func(bool, ...string) []byte) func(bool, ...string) authority.PopulationView {
	return func(wantSuccess bool, args ...string) authority.PopulationView {
		t.Helper()
		data := run(wantSuccess, append(args, "--json")...)
		var v authority.PopulationView
		if !wantSuccess {
			return v
		}
		require.NoError(t, json.Unmarshal(data, &v))
		require.NotEmpty(t, v.Action)
		return v
	}
}

func TestPopulationAdministrationCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseIssuerAdministration(t, false, binary, issuerAdminTestOptions{population: func(operator, observer issuerAPIClient) {
		run := populationCommandRunner(t, operator)
		call := populationJSONRunner(t, run)
		unauthorized := populationCommandRunner(t, observer)
		unauthorized(false, "group", "list", "--json")
		unauthorized(false, "crypto", "impact", "--format=csv")
		unauthorized(false, "crypto", "inventory", "--format=html")
		unauthorized(false, "crypto", "summary", "--format=html")
		approveAndApply := func(draft authority.PopulationView) {
			t.Helper()
			require.Len(t, draft.Fingerprint, 64)
			require.Nil(t, draft.Activation)
			fp := "--fingerprint=" + draft.Fingerprint
			review := call(true, "group", "plan", "show", fp)
			require.Equal(t, draft.Plan, review.Plan)
			approval := call(true, "group", "plan", "approve", fp)
			require.NotNil(t, approval.Approval)
			require.Nil(t, approval.Activation)
			done := call(true, "group", "plan", "apply", fp)
			require.NotNil(t, done.Activation)
			require.Equal(t, draft.Revision.Number+1, done.Revision.Number)
		}
		before := call(true, "group", "list")
		require.Len(t, before.Groups, 1)
		draft := call(true, "group", "create", "remediation", "--preview")
		require.Equal(t, before.Revision, call(true, "group", "list").Revision)
		call(false, "group", "plan", "apply", "--fingerprint="+draft.Fingerprint)
		approveAndApply(draft)
		table := string(run(true, "group", "list"))
		require.Contains(t, table, "Certificate groups")
		require.Contains(t, table, "remediation")
		require.NotContains(t, table, "Administrative details")
		csvPage := run(true, "group", "list", "--limit=1", "--format=csv")
		records, err := csv.NewReader(bytes.NewReader(csvPage)).ReadAll()
		require.NoError(t, err)
		require.Len(t, records, 2)
		require.Equal(t, "nextCursor", records[0][len(records[0])-1])
		cursor := records[1][len(records[1])-1]
		require.NotEmpty(t, cursor)
		lastPage := run(true, "group", "list", "--limit=1", "--cursor="+cursor, "--format=html")
		require.Contains(t, string(lastPage), "Continuation page")
		require.NotContains(t, string(lastPage), "More records are available")
		first := call(true, "group", "list", "--limit=1")
		require.Len(t, first.Groups, 1)
		require.NotEmpty(t, first.Cursor)
		second := call(true, "group", "list", "--limit=1", "--cursor="+first.Cursor)
		require.Len(t, second.Groups, 1)
		require.NotEqual(t, first.Groups[0].ID, second.Groups[0].ID)
		require.Equal(t, first.At, second.At)
		require.Empty(t, second.Cursor)
		shown := call(true, "group", "show", "remediation")
		require.Len(t, shown.Groups, 1)
		target := shown.Groups[0].ID
		impact := call(true, "crypto", "impact", "--algorithm=ECDSA-P256")
		require.Len(t, impact.Exposure, 1)
		thumb := "--thumbprint=" + impact.Exposure[0].Thumbprint
		impactPage := string(run(true, "crypto", "impact", "--algorithm=ECDSA-P256", "--format=html"))
		require.Contains(t, impactPage, impact.Exposure[0].Thumbprint)
		require.Contains(t, impactPage, "Expiry schedule")
		require.Contains(t, impactPage, "Algorithm ECDSA-P256")
		require.Contains(t, impactPage, "<meter")
		require.NotContains(t, impactPage, "<script")
		draft = call(true, "group", "move", thumb, "--to=remediation", "--reason=Review key exposure")
		require.Len(t, draft.Moves, 1)
		approveAndApply(draft)
		call(false, "group", "list", "--limit=1", "--cursor="+first.Cursor)
		members := call(true, "group", "search", "--filter=group = \"remediation\" AND family = \"ECDSA\"")
		require.Len(t, members.Members, 1)
		require.Equal(t, target, members.Members[0].Current)
		inventory := call(true, "crypto", "inventory", "--group=remediation", thumb)
		require.Len(t, inventory.Inventory, 1)
		item := inventory.Inventory[0]
		require.Equal(t, target.String(), item.Group)
		require.Equal(t, "remediation", item.GroupName)
		require.Equal(t, impact.Exposure[0].Thumbprint, item.Thumbprint)
		require.Equal(t, "ECDSA-P256", item.Algorithm)
		for _, command := range []string{"inventory", "impact"} {
			args := []string{"crypto", command, "--group=remediation", "--algorithm=ECDSA-P256"}
			for _, format := range []string{"table", "html", "csv"} {
				data := run(true, append(args, "--format="+format)...)
				require.Contains(t, string(data), item.Thumbprint)
				require.Contains(t, string(data), item.Algorithm)
				require.Contains(t, string(data), "cn")
				if format == "csv" {
					records, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
					require.NoError(t, err)
					require.Len(t, records, 2)
					for column, want := range map[string]string{"cn": item.CN, "serial": item.Serial, "issuerDN": item.IssuerDN, "thumbprint": item.Thumbprint, "generation": item.Generation, "groupName": "remediation"} {
						index := slices.Index(records[0], column)
						require.GreaterOrEqual(t, index, 0)
						require.Equal(t, want, records[1][index])
					}
				}
			}
		}
		require.Equal(t, draft.Moves, call(true, "group", "history", thumb).Moves)
		for _, action := range [][]string{
			{"group", "history", thumb}, {"group", "search", thumb}, {"group", "plan", "list"},
		} {
			output := run(true, append(action, "--format=csv")...)
			page, err := csv.NewReader(bytes.NewReader(output)).ReadAll()
			require.NoError(t, err)
			require.Greater(t, len(page), 1)
			require.Equal(t, "authority", page[0][0])
		}
		for _, action := range []string{"show", "timeline", "audit"} {
			require.Equal(t, "policy."+action, call(true, "policy", action, "--group=remediation").Action)
		}
		eval := call(true, "policy", "evaluate", "--operation=rekey", "--algorithm=ML-DSA-44", "--group=remediation", thumb)
		require.NotNil(t, eval.Decision)
		require.True(t, eval.Decision.Allowed(), eval.Decision.Reason)
		require.Equal(t, decision.Rekey, eval.Decision.Operation)
		require.Equal(t, "ML-DSA-44", eval.Decision.Subject.Name)
		summary := call(true, "crypto", "summary", "--group=remediation")
		require.Equal(t, eval.Revision, summary.Revision)
		require.NotNil(t, summary.Summary)
		require.Equal(t, 1, summary.Summary.Total)
		require.Equal(t, shown.Groups, call(true, "group", "show", target.String()).Groups)
		require.Len(t, call(true, "group", "plan", "list").Plans, 2)

		// Exercise the distributed examples through both command and wire parsers.
		examples, err := filepath.Abs(filepath.Join("..", "..", "docs", "examples"))
		require.NoError(t, err)
		file := func(name string) string {
			return filepath.Join(examples, "population-"+name+".json")
		}
		const scope = "--group=remediation"
		approveAndApply(call(true, "policy", "set", scope, "--file="+file("gap"), "--reason=Set renewal window"))
		const gap = "--at=2029-04-01T00:00:00Z"
		timeline := call(true, "policy", "timeline", scope, gap)
		require.Len(t, timeline.Timeline, 5)
		require.Contains(t, string(run(true, "policy", "timeline", scope, gap, "--format=table")), "NO_ACTIVE_WINDOW")
		require.Equal(t, "NO_ACTIVE_WINDOW", timeline.Timeline[2].Effect)
		require.True(t, timeline.Timeline[2].Current)
		require.Equal(t, "NO_ACTIVE_WINDOW", call(true, "policy", "evaluate", scope, "--operation=renew", thumb, gap).Decision.Reason)
		approveAndApply(call(true, "policy", "restriction", "set", "--file="+file("emergency"), "--emergency", "--reason=Check holder keys"))
		require.Len(t, call(true, "policy", "restriction", "list").Restrictions, 1)
		const grace = "--at=2029-03-01T00:00:00Z"
		require.Equal(t, "ALGORITHM_RESTRICTED", call(true, "policy", "evaluate", scope, "--operation=renew", thumb, grace).Decision.Reason)
		approveAndApply(call(true, "policy", "exception", "set", "--file="+file("temporary")))
		require.Len(t, call(true, "policy", "exception", "list", scope).Exceptions, 1)
		require.Contains(t, string(run(true, "policy", "exception", "list", scope, "--format=csv")), "short-grace")
		require.Contains(t, string(run(true, "policy", "restriction", "list", scope, "--format=html")), "subject-p256")
		granted := call(true, "policy", "evaluate", scope, "--operation=renew", thumb, grace).Decision
		require.True(t, granted.Allowed(), granted.Reason)
		require.Len(t, granted.Exceptions, 1)
		denied := call(true, "policy", "evaluate", scope, "--operation=renew", thumb, "--at=2029-03-31T00:00:00Z").Decision
		require.Equal(t, "ALGORITHM_RESTRICTED", denied.Reason)
		filtered := call(true, "crypto", "impact", "--filter=restriction = \"subject-p256\"", grace)
		require.Len(t, filtered.Exposure, 1)
		require.Equal(t, []string{"short-grace"}, filtered.Exposure[0].Exceptions)
		approveAndApply(call(true, "policy", "exception", "revoke", "--name=short-grace", "--reason=Close grace"))
		approveAndApply(call(true, "policy", "restriction", "remove", "--name=subject-p256", "--reason=Complete exercise"))
		approveAndApply(call(true, "policy", "set", scope, "--file="+file("return"), "--reason=Require new key"))
		response := call(true, "policy", "evaluate", scope, "--operation=rekey", "--algorithm=ML-DSA-44", thumb)
		require.True(t, response.Decision.Allowed(), response.Decision.Reason)

		// Check the same cutover through inventory, audit and renewal
		// diagnostics with a real CLI, before editing the window itself.
		banFile := filepath.Join(t.TempDir(), "retire.json")
		cutover := time.Date(2029, 4, 1, 0, 0, 0, 0, time.UTC)
		ban, err := json.Marshal(decision.Restriction{
			ID: "retire-new-key", Version: 1, State: decision.Prohibit,
			Reason: "Retire replacement profile", Start: cutover,
			Operations: []decision.Operation{decision.Rekey},
			Roles:      []decision.CryptoRole{decision.ReplacementKey},
			Profile:    decision.Algorithm{Name: "ML-DSA-44"},
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(banFile, ban, 0600))
		approveAndApply(call(true, "policy", "restriction", "set", "--file="+banFile, "--reason=Schedule retirement"))
		projection := call(true, "crypto", "summary", scope, grace).Summary
		require.NotNil(t, projection)
		require.False(t, projection.Indeterminate)
		require.True(t, projection.FutureUntil.Equal(cutover.Add(30*24*time.Hour)), projection)
		for _, format := range []string{"table", "csv", "html"} {
			summaryReport := string(run(true, "crypto", "summary", scope, grace, "--format="+format))
			require.Contains(t, summaryReport, projection.FutureUntil.UTC().Format(time.RFC3339))
		}
		beforeCutover := call(true, "policy", "evaluate", scope, "--operation=renew", thumb, grace).Decision
		require.Equal(t, []decision.Algorithm{{Name: "ML-DSA-44"}}, beforeCutover.RekeyProfiles)
		atCutover := call(true, "policy", "evaluate", scope, "--operation=renew", thumb, gap).Decision
		require.Equal(t, "OPERATION_DENIED", atCutover.Reason)
		require.Empty(t, atCutover.RekeyProfiles)
		findings := call(true, "policy", "audit", scope, gap).Findings
		var rekeyCodes []string
		for _, finding := range findings {
			if finding.Operation == decision.Rekey {
				rekeyCodes = append(rekeyCodes, finding.Code)
			}
		}
		require.Contains(t, rekeyCodes, "NO_ALLOWED_PROFILE")
		require.Contains(t, rekeyCodes, "NO_SUCCESSOR_WINDOW")
		require.Contains(t, string(run(true, "policy", "audit", scope, gap, "--format=html")), "NO_SUCCESSOR_WINDOW")
		approveAndApply(call(true, "policy", "restriction", "remove", "--name=retire-new-key", "--reason=End exercise"))

		approveAndApply(call(true, "policy", "remove-profile", "--groups=remediation", "--algorithm=ML-DSA-44", "--reason=Close rekey"))
		require.Equal(t, "OPERATION_DENIED", call(true, "policy", "evaluate", scope, "--operation=rekey", "--algorithm=ML-DSA-44", thumb).Decision.Reason)
		raw, err := os.ReadFile(file("inactive"))
		require.NoError(t, err)
		var inactive authority.PopulationRequest
		require.NoError(t, json.Unmarshal(raw, &inactive))
		cleared := call(true, "policy", "clear", "--group="+inactive.Group, "--reason="+inactive.Reason)
		require.Equal(t, inactive.Action, cleared.Action)
		approveAndApply(cleared)

		approveAndApply(call(true, "group", "clone", "remediation", "--name=sandbox", "--reason=Prepare empty destination"))
		approveAndApply(call(true, "group", "update", "sandbox", "--description=Test destination", "--reason=Label group"))
		access := filepath.Join(t.TempDir(), "bindings.json")
		require.NoError(t, os.WriteFile(access, []byte(`[{"protocol":"native","provisioner":"test","binding":"all"}]`), 0600))
		approveAndApply(call(true, "group", "update", "sandbox", "--access="+access, "--reason=Set access"))
		require.Len(t, call(true, "group", "show", "sandbox").Groups[0].Access, 1)
		require.NoError(t, os.WriteFile(access, []byte("[]"), 0600))
		approveAndApply(call(true, "group", "update", "sandbox", "--access="+access, "--reason=Clear access"))
		require.Empty(t, call(true, "group", "show", "sandbox").Groups[0].Access)
		approveAndApply(call(true, "group", "rename", "sandbox", "--name=transition", "--reason=Rename group"))
		approveAndApply(call(true, "group", "enable", "transition", "--reason=Accept memberships"))
		split := call(true, "group", "split", "--from=remediation", "--to=transition", "--key-algorithm=ECDSA", "--reason=Reassign ECDSA")
		require.Len(t, split.Moves, 1)
		approveAndApply(split)
		approveAndApply(call(true, "group", "create", "second"))
		merge := call(true, "group", "merge", "--from=transition,second", "--to=remediation", "--reason=Consolidate")
		require.Len(t, merge.Moves, 1)
		approveAndApply(merge)
		approveAndApply(call(true, "group", "disable", "second", "--reason=Suspend membership"))
		approveAndApply(call(true, "group", "archive", "second", "--reason=Retire group"))
		approveAndApply(call(true, "group", "delete", "second", "--reason=Remove empty group"))
		csv := filepath.Join(t.TempDir(), "members.csv")
		require.NoError(t, os.WriteFile(csv, []byte("thumbprint\n"+impact.Exposure[0].Thumbprint+"\n"+impact.Exposure[0].Thumbprint+"\n"), 0600))
		csvMove := call(true, "group", "move", "--input="+csv, "--to=transition", "--reason=Inspect selection", "--preview")
		require.Len(t, csvMove.Moves, 1)
		require.Equal(t, []string{impact.Exposure[0].Thumbprint}, csvMove.Selection.Duplicates)
		require.Equal(t, target, call(true, "group", "search", thumb).Members[0].Current)
	}})
}
