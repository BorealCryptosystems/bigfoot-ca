// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/stretchr/testify/require"
)

// The existing local fixture supplies exact, registered population artifacts.
// This test adds independent verification, without rerunning its CLI or store
// campaigns and without replacing any issuing or publishing component.
func TestIssuerContinuityExternalDN(t *testing.T) {
	runner, proof := os.Getenv("BIGFOOT_CONTINUITY_CLIENT_RUNNER"), os.Getenv("BIGFOOT_CONTINUITY_PROOF")
	if runner == "" || proof == "" {
		t.Skip("requires the pinned external continuity peer runner and proof directory")
	}
	for _, partition := range []bool{false, true} {
		name := "dn-continuous"
		if partition {
			name = "dn-partitioned"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newIssuerContinuityFixture(t, registry.Bolt, partition)
			store, err := registry.Open(fixture.directory, fixture.config)
			require.NoError(t, err)
			defer func() { require.NoError(t, store.Close()) }()
			chain, err := store.LoadPath(fixture.document.Request.Source)
			require.NoError(t, err)
			require.Len(t, chain.DER, 2)
			directory := t.TempDir()
			public := map[string][]byte{
				"root.pem": chain.DER[0], "source.pem": chain.DER[1],
				"target.pem":      fixture.document.Request.Intermediates[0],
				"source-leaf.pem": fixture.leaf, "target-leaf.pem": fixture.document.Proof.TrialLeaf,
				"source.crl.pem": fixture.list, "target.crl.pem": fixture.document.Proof.TrialCRL,
			}
			for file, raw := range public {
				kind := "CERTIFICATE"
				if file == "source.crl.pem" || file == "target.crl.pem" {
					kind = "X509 CRL"
				}
				continuityExternalPEM(t, directory, file, kind, raw)
			}
			manifest := map[string]any{"kind": "dn", "authority": store.AuthorityID().String(),
				"hierarchy": name, "files": []string{"root.pem", "source.pem", "target.pem", "source-leaf.pem", "target-leaf.pem", "source.crl.pem", "target.crl.pem"}}
			raw, err := json.Marshal(manifest)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(directory, "manifest.json"), raw, 0600))
			command := exec.CommandContext(t.Context(), "python3", "-B", runner, directory, filepath.Join(proof, name))
			output, err := command.CombinedOutput()
			t.Log(string(output))
			require.NoError(t, err)
		})
	}
}
