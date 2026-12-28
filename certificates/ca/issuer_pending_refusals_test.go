// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuerPendingRevisionRefusals(t *testing.T) {
	f := preparedIssuerFixture(t)
	manifest, err := os.ReadFile(f.manifest)
	require.NoError(t, err)
	configuration, err := os.ReadFile(f.configuration)
	require.NoError(t, err)
	for _, name := range []string{
		"candidate", "zero-candidate", "approval", "policy", "base", "authority", "settings",
		"grants", "nested-pending", "roles", "source", "manager-capacity", "lifetime",
		"duplicate", "unknown", "relative-manifest", "relative-config", "missing-file", "no-grants", "canceled", "nil-context",
		"candidate-array", "candidate-uppercase", "candidate-short",
	} {
		t.Run(name, func(t *testing.T) {
			changed := f
			changed.filename = filepath.Join(t.TempDir(), "runtime.json")
			changed.manifest = filepath.Join(t.TempDir(), "manifest.json")
			changed.configuration = filepath.Join(t.TempDir(), "configuration.json")
			require.NoError(t, os.WriteFile(changed.configuration, configuration, 0600))
			var doc IssuerBootstrapFile
			require.NoError(t, json.Unmarshal(manifest, &doc))
			ctx := t.Context()
			switch name {
			case "candidate":
				changed.candidate[0] ^= 1
			case "zero-candidate":
				changed.candidate = registry.Digest{}
			case "approval":
				doc.Approval[0] ^= 1
			case "policy":
				doc.Policies.Certificates[0].Scope.Population = "other"
			case "base":
				doc.Service.Revision.Number++
			case "authority":
				doc.Service.RegistryConfiguration.Site.Authority = uuid.New()
			case "settings":
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(configuration, &fields))
				fields["address"] = json.RawMessage(`"127.0.0.1:12345"`)
				raw, err := json.Marshal(fields)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(changed.configuration, raw, 0600))
			case "grants":
				doc.Service.Administration = f.doc.Administration
			case "nested-pending":
				doc.Service.PendingRevision = &IssuerPendingRevisionFile{}
			case "roles":
				doc.Service.OtherRoles = nil
			case "source":
				doc.Service.Sources[0].Local.Reference = filepath.Join(t.TempDir(), "missing.pem")
			case "manager-capacity":
				doc.Service.TokenManagers = make([]IssuerTokenManager, registry.MaxPlanIssuers+1)
			case "lifetime":
				doc.Policies.LifetimeSeconds++
			case "no-grants":
				changed.doc.Administration = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-context":
				ctx = nil
			}
			writeBootstrap(t, changed.manifest, doc)
			if name == "unknown" || name == "duplicate" {
				raw, err := os.ReadFile(changed.manifest)
				require.NoError(t, err)
				field := `,"unknown":true}`
				if name == "duplicate" {
					field = `,"approval":null}`
				}
				require.NoError(t, os.WriteFile(changed.manifest, append(raw[:len(raw)-1], []byte(field)...), 0600))
			}
			if name == "relative-config" {
				changed.configuration = "configuration.json"
			}
			if name == "relative-manifest" {
				changed.manifest = "manifest.json"
			}
			if name == "missing-file" {
				changed.manifest = filepath.Join(t.TempDir(), "missing.json")
			}
			changed.writePending(t)
			if name == "candidate-array" || name == "candidate-uppercase" || name == "candidate-short" {
				raw, err := os.ReadFile(changed.filename)
				require.NoError(t, err)
				var document map[string]any
				require.NoError(t, json.Unmarshal(raw, &document))
				pending := document["pendingRevision"].(map[string]any)
				switch name {
				case "candidate-array":
					pending["candidate"] = f.candidate
				case "candidate-uppercase":
					pending["candidate"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
				case "candidate-short":
					pending["candidate"] = "01"
				}
				raw, err = json.Marshal(document)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(changed.filename, raw, 0600))
			}
			opened, err := LoadIssuerService(ctx, changed.cfg, changed.filename)
			require.Error(t, err)
			require.Nil(t, opened)
			store, err := registry.Open(f.doc.RegistryDirectory, f.doc.RegistryConfiguration)
			require.NoError(t, err, "failed startup must release the store")
			head, err := store.CurrentRevision()
			require.NoError(t, err)
			require.Equal(t, f.doc.Revision, head)
			publication, err := store.CRLStatus(f.scope)
			require.NoError(t, err)
			require.Equal(t, f.publication, publication)
			require.NoError(t, store.Close())
		})
	}
}
