// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func probeOfflineStatus(t *testing.T, env []string, binary, path string, issuer []byte, authority map[string]json.RawMessage) {
	t.Helper()
	block, _ := pem.Decode(issuer)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("missing intermediate")
	}
	id := "00000000-0000-0000-0000-000000000000"
	if raw := authority["authorityId"]; len(raw) > 0 {
		if err := json.Unmarshal(raw, &id); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256(block.Bytes)
	fingerprint := hex.EncodeToString(sum[:])
	query := []string{"ca", "revocation", "status", "123", "--authority-id=" + id, "--issuer-sha256=" + fingerprint, "--json"}
	local := append(query[:len(query):len(query)], "--offline", "--ca-config="+path)
	check := func(env []string) {
		t.Helper()
		raw := runSensitive(t, env, binary, "offline read", local...)
		var got struct{ AuthorityID, IssuerSHA256, Serial, State string }
		if json.Unmarshal(raw, &got) != nil || got.Serial != "123" || got.State != "NOT_FOUND" || got.IssuerSHA256 != fingerprint || got.AuthorityID != id {
			t.Fatal("missing serial was not reported with its exact authority and issuer")
		}
	}
	check(env)
	t.Log("stopped store reported NOT_FOUND with bound identifiers")
	// An unavailable configuration is intentional. A usage error must take
	// precedence over any attempt to load it, read a key or reach a listener.
	invalid := append(query[:len(query):len(query)], "--offline", "--ca-config="+path+".missing")
	for _, flag := range []string{"client-key-password-file", "client-key", "client-cert", "ca-url", "root", "context", "admin-cert", "admin-key", "admin-password-file", "password-file", "admin-subject", "admin-name", "admin-provisioner", "admin-issuer"} {
		t.Run("offline-"+flag, func(t *testing.T) {
			for _, value := range []string{"absent", ""} {
				opt := "--" + flag + "=" + value
				if flag == "client-key-password-file" && value != "" {
					expectModeError(t, env, binary, "offline status cannot use online credentials or endpoints", append(local, opt)...)
				}
				expectModeError(t, env, binary, "offline status cannot use online credentials or endpoints", append(invalid, opt)...)
			}
		})
	}
	expectModeError(t, env, binary, "offline status cannot use online credentials or endpoints", append(invalid, "--admin-name=absent", "--client-cert=", "--client-key=absent")...)
	for _, opt := range []string{"--ca-config=absent", "--ca-config="} {
		expectModeError(t, env, binary, "--ca-config requires --offline", append(query, opt)...)
	}
	// Injected defaults and an explicit empty option have distinct contracts.
	defaults := append(env, "BIGFOOT_CA_URL=https://127.0.0.1:1", "BIGFOOT_ROOT=absent", "BIGFOOT_ADMIN_CERT=absent", "BIGFOOT_ADMIN_KEY=absent", "BIGFOOT_ADMIN_PASSWORD_FILE=absent")
	check(defaults)
	expectModeError(t, defaults, binary, "offline status cannot use online credentials or endpoints", append(invalid, "--admin-cert=absent")...)
}

func expectModeError(t *testing.T, env []string, binary, diagnostic string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	var exited *exec.ExitError
	if !errors.As(err, &exited) || exited.ExitCode() != 1 || ctx.Err() != nil || len(output) != 0 || !strings.Contains(stderr.String(), diagnostic) {
		t.Errorf("expected exit 1, no output and %q, got %T, stdout bytes %d", diagnostic, err, len(output))
	}
}

// A conflict must be decided before a command tries to open any key file,
// starts an authentication flow or writes to the selected CA.
func TestExplicitModes(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Fatal("missing real CLI")
	}
	dir := t.TempDir()
	env := append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "home"), "TMP="+dir, "TEMP="+dir)
	for _, op := range []string{"ca certificate", "ca sign", "ca renew", "ca rekey", "ca revoke", "ca token", "ssh certificate", "ssh renew", "ssh rekey", "ssh revoke", "ssh check-host", "ssh login", "ssh logout", "ssh config", "ssh hosts", "ssh proxycommand"} {
		t.Run(op, func(t *testing.T) {
			args := strings.Fields(op)
			expectModeError(t, env, binary, "offline operation cannot use a TLS client identity", append(args, "--offline", "--client-key-password-file=")...)
			expectModeError(t, env, binary, "--ca-config requires --offline", append(args, "--ca-config=absent")...)
		})
	}
	for _, op := range []string{"add", "list", "remove", "update"} {
		expectModeError(t, env, binary, "local configuration cannot use online credentials or endpoints", "ca", "provisioner", op, "--ca-config=absent", "--admin-issuer=")
	}
	expectModeError(t, env, binary, "--target-chain", "crl", "inspect", "--client-key-password-file=absent", "absent")
	expectModeError(t, env, binary, "supply one local CRL", "crl", "inspect", "--ca=missing", "--target-chain=missing", "--client-key-password-file=", "absent")
	expectModeError(t, env, binary, "administrative credentials require --admin", "ca", "provisioner", "list", "--admin-name=")
	expectModeError(t, env, binary, "cannot select a service identity", "ssh", "logout", "--all", "--client-cert=absent")
	expectModeError(t, env, binary, "cannot select a service identity", "ssh", "config", "--team=absent", "--client-key=")
}
