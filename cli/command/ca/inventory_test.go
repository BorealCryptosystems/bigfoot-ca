// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/command"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func inventoryCLISite(t *testing.T) (string, string, registry.Config) {
	dir, path, cfg, _ := inventoryCLIKeySite(t)
	return dir, path, cfg
}

func inventoryCLIKeySite(t *testing.T) (string, string, registry.Config, *ecdsa.PrivateKey) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "registry")
	site, err := registry.Begin(dir, registry.Bolt, sha256.Sum256([]byte("operator key plan")), sha256.Sum256([]byte("operator configuration")))
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Inventory test"}}, key)
	require.NoError(t, err)
	cfg, err := registry.Resume(dir, site, csr, func(actual registry.Site, spki, challenge []byte) error {
		pub, err := x509.ParsePKIXPublicKey(spki)
		if err != nil || actual != site {
			return registry.ErrInvalid
		}
		parsed, ok := pub.(*ecdsa.PublicKey)
		if !ok || !parsed.Equal(key.Public()) {
			return registry.ErrInvalid
		}
		signature, err := ecdsa.SignASN1(rand.Reader, key, challenge)
		if err != nil || !ecdsa.VerifyASN1(parsed, challenge, signature) {
			return registry.ErrInvalid
		}
		return nil
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "pinned-registry.json")
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0600))
	return dir, path, cfg, key
}

func inventoryCLIHash(t *testing.T, dir string) [32]byte {
	t.Helper()
	h := sha256.New()
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		h.Write([]byte(path))
		h.Write(data)
		return nil
	}))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func runInventoryCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var output bytes.Buffer
	app := cli.NewApp()
	app.Writer, app.ErrWriter = &output, &output
	// Use the actual registered ca tree, including its inventory entry.
	for _, c := range command.Retrieve() {
		if c.Name == "ca" {
			app.Commands = []cli.Command{c}
		}
	}
	require.Len(t, app.Commands, 1)
	err := app.Run(append([]string{"bigfoot", "ca", "inventory"}, args...))
	return output.String(), err
}

func TestInventoryCommandReadOnly(t *testing.T) {
	dir, cfgPath, cfg := inventoryCLISite(t)
	before := inventoryCLIHash(t, dir)
	observations := filepath.Join(t.TempDir(), "observations.json")
	require.NoError(t, os.WriteFile(observations, []byte(fmt.Sprintf(`{"schema":1,"authority":%q,"clients":[{"id":"client-not-observed","observations":[]}]}`, cfg.Site.Authority.String())), 0600))
	args := []string{"--registry-dir", dir, "--registry-config", cfgPath, "--observations", observations, "--as-of", "2026-12-26T00:00:00Z"}
	text, err := runInventoryCLI(t, args...)
	require.NoError(t, err)
	require.Contains(t, text, "client-not-observed: UNKNOWN")
	require.Contains(t, text, "no retirement authorization")
	require.Contains(t, text, "No retirement key selected; dependencies not evaluated.")
	require.NotContains(t, text, "0 issued certificates depend")

	raw, err := runInventoryCLI(t, append(args, "--json")...)
	require.NoError(t, err)
	var shape map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &shape))
	selection, ok := shape["RetirementKeys"].([]any)
	require.True(t, ok, "unevaluated selection must be [] rather than null")
	require.Empty(t, selection)
	for _, field := range []string{"DependentIssuances", "PotentialDependentIssuances"} {
		value, present := shape[field]
		require.True(t, present, "required JSON field %s", field)
		require.Nil(t, value, "unevaluated JSON field %s", field)
	}
	var report inventoryReportJSON
	require.NoError(t, json.Unmarshal([]byte(raw), &report))
	require.Equal(t, cfg.Site.Authority, report.Inventory.Authority)
	require.Len(t, report.Clients, 1)
	require.Empty(t, report.Clients[0].Observations)
	require.Equal(t, before, inventoryCLIHash(t, dir))
	_, err = runInventoryCLI(t, "--registry-dir", dir, "--registry-config", cfgPath, "--json")
	require.NoError(t, err)
	require.Equal(t, before, inventoryCLIHash(t, dir))
}

func TestInventoryCommandRefusals(t *testing.T) {
	dir, cfgPath, _ := inventoryCLISite(t)
	before := inventoryCLIHash(t, dir)
	bad := filepath.Join(t.TempDir(), "bad-observations.json")
	require.NoError(t, os.WriteFile(bad, []byte(`{"schema":1,"unknown":"private-marker-not-to-echo"}`), 0600))
	base := []string{"--registry-dir", dir, "--registry-config", cfgPath}
	for _, flags := range [][]string{
		{"--observations", bad}, {"--max-read-bytes", "1"}, {"--max-read-rows", "0"},
		{"--timeout", "0s"}, {"--as-of", "not-a-date"}, {"--retire-key", "private-marker-not-to-echo"},
		{"--registry-config", dir}, {"--observations", bad, "--max-observation-bytes", "1"},
	} {
		t.Run(strings.Join(flags[:1], ""), func(t *testing.T) {
			out, err := runInventoryCLI(t, append(append([]string{}, base...), flags...)...)
			require.Error(t, err)
			require.NotContains(t, out+err.Error(), "private-marker-not-to-echo")
			require.Equal(t, before, inventoryCLIHash(t, dir))
		})
	}
	_, err := runInventoryCLI(t)
	require.Error(t, err)
	require.Equal(t, before, inventoryCLIHash(t, dir))
}

func TestInventoryCommandMissingDirectoryDoesNotCreate(t *testing.T) {
	dir, cfgPath, _ := inventoryCLISite(t)
	before := inventoryCLIHash(t, dir)
	parent := t.TempDir()
	missing := filepath.Join(parent, "absent")
	out, err := runInventoryCLI(t, "--registry-dir", missing, "--registry-config", cfgPath, "--json")
	require.Error(t, err)
	require.Empty(t, out)
	_, statErr := os.Lstat(missing)
	require.True(t, os.IsNotExist(statErr))
	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	require.Empty(t, entries)
	require.Equal(t, before, inventoryCLIHash(t, dir))
}

func TestInventoryCommandRetirementDiagnostics(t *testing.T) {
	dir, cfgPath, _ := inventoryCLISite(t)
	for _, tc := range []struct {
		count     int
		key, code string
	}{
		{1, "private-marker", "retirement-key-invalid"},
		{257, strings.Repeat("a", 64), "retirement-key-limit"},
	} {
		args := []string{"--registry-dir", dir, "--registry-config", cfgPath}
		for i := 0; i < tc.count; i++ {
			args = append(args, "--retire-key", tc.key)
		}
		out, err := runInventoryCLI(t, args...)
		var diagnostic *registry.InventoryObservationError
		require.True(t, errors.As(err, &diagnostic))
		require.Equal(t, tc.code, diagnostic.Code)
		require.NotContains(t, out+err.Error(), "private-marker")
	}
}

func TestInventoryTextHistoricalAlternative(t *testing.T) {
	// Pure output-format unit: public report input, no simulated CA or store.
	var output bytes.Buffer
	report := registry.InventoryReport{Clients: []registry.ClientDependencies{{
		ID: "reader",
		Alternatives: []registry.UseAlternatives{{
			Use: "service", Purpose: "tls-server",
			Evidence: []registry.AlternativeEvidence{{
				EvidenceSHA256: strings.Repeat("a", 64), ObservedAt: "2026-12-26T00:00:00Z",
				AnchorAvailable: false,
			}},
		}},
	}}}
	require.NoError(t, writeInventoryText(&output, report))
	require.Contains(t, output.String(), "anchor available=false (not in approved inventory; historical observation)")
}

func TestInventoryTextPotentialStates(t *testing.T) {
	// Pure rendering test of public report values; no issuing component is faked.
	for _, state := range []registry.EffectState{registry.EffectUncertain, registry.EffectIsolated} {
		id := uuid.New()
		report := registry.InventoryReport{
			RetirementKeys:              []registry.Digest{{1}},
			PotentialDependentIssuances: []uuid.UUID{id},
			Inventory:                   registry.PublicInventory{Issuances: []registry.InventoryIssuance{{ID: id, State: state}}},
		}
		var output bytes.Buffer
		require.NoError(t, writeInventoryText(&output, report))
		require.Contains(t, output.String(), "1 uncertain or isolated effects potentially depend")
		require.Contains(t, output.String(), "Potentially dependent effect "+id.String()+": state="+string(state))
		require.Contains(t, output.String(), "leaf not known")
		require.NotContains(t, output.String(), "reconcile before retirement")
		raw, err := json.Marshal(inventoryJSONView(report))
		require.NoError(t, err)
		var decoded map[string]any
		require.NoError(t, json.Unmarshal(raw, &decoded))
		require.Equal(t, []any{id.String()}, decoded["PotentialDependentIssuances"])
	}
}
