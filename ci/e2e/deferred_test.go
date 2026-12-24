// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeferredEnrollmentAndTLSClaims(t *testing.T) {
	cli, server := os.Getenv("BIGFOOT_CLI_BIN"), os.Getenv("BIGFOOT_CA_BIN")
	if cli == "" || server == "" {
		t.Fatal("binary paths are required")
	}
	dir := t.TempDir()
	env := append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "home"))
	clientClaims := run(t, env, cli, "CLI capability response", "capabilities")
	serverClaims := run(t, env, server, "CA capability response", "capabilities")
	if !bytes.Equal(clientClaims, serverClaims) {
		t.Fatal("capability announcements differ")
	}
	var matrix capabilityMatrix
	if err := json.Unmarshal(clientClaims, &matrix); err != nil || matrix.SchemaVersion != 1 {
		t.Fatal("expected a versioned capability response")
	}
	checkClaim := func(operation, protocol, algorithm string) {
		t.Helper()
		name := strings.ToLower(operation + " " + protocol)
		for _, forbidden := range []string{"9883", "cmp", "kem.offline", "kem.import", "offline.enroll"} {
			if strings.Contains(name, forbidden) {
				t.Fatalf("unexpected enrollment claim %s", operation)
			}
		}
		if strings.Contains(name, "tls") && (strings.HasPrefix(algorithm, "id-MLDSA") || strings.Contains(strings.ToLower(algorithm), "composite")) {
			t.Fatalf("composite signature advertised for TLS: %s", algorithm)
		}
	}
	for _, entry := range matrix.Entries {
		checkClaim(entry.Operation, entry.Protocol, entry.Algorithm)
	}
	profiles := map[string]bool{}
	for _, feature := range matrix.Features {
		checkClaim(feature.Name, "", feature.Algorithm)
		if feature.Name == "acme.pop" {
			profiles[feature.Algorithm] = true
		}
	}
	if len(profiles) != 15 || !profiles["ML-KEM-768"] || !profiles["id-MLKEM768-X25519-SHA3-256"] {
		t.Fatal("expected the simple and composite ACME proof profiles")
	}
	for _, profile := range []string{"ML-KEM-768", "id-MLKEM768-X25519-SHA3-256"} {
		for _, option := range []string{"--kem-enrollment=rfc9883", "--kem-enrollment=cmp", "--kem-enrollment=offline", "--kem-enrollment=import", "--offline"} {
			t.Run(profile+"/"+option, func(t *testing.T) {
				outDir := t.TempDir()
				cert, key := filepath.Join(outDir, "cert"), filepath.Join(outDir, "key")
				cmd := exec.CommandContext(t.Context(), cli, "ca", "certificate", "example.invalid", cert, key, "--kty", profile, option)
				cmd.Env = env
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				out, err := cmd.Output()
				var exit *exec.ExitError
				want := "only acme-pop-01 is available for a new KEM order"
				if option == "--offline" {
					want = "--offline is not supported for KEM certificate"
				}
				if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 || !strings.Contains(stderr.String(), want) {
					t.Fatal("missing explicit KEM refusal on stderr")
				}
				if files, err := os.ReadDir(outDir); err != nil || len(files) != 0 {
					t.Fatal("refused enrollment left an output file")
				}
			})
		}
	}
}
