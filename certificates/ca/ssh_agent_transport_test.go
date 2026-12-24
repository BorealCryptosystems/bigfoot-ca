// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"
)

// Use a fresh foreground OpenSSH agent, never the user's authentication
// socket. Supervise startup with the same deadline as the CA process.
func verifySSHAgentIsolation(t *testing.T, cli, origin, root, wrong, pw string, service []string) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "agent.sock")
	t.Setenv("BIGFOOTPATH", filepath.Join(t.TempDir(), "login"))
	t.Setenv("SSH_AUTH_SOCK", socket)
	t.Setenv("SSH_AGENT_PID", "")
	cmd := exec.CommandContext(t.Context(), "ssh-agent", "-D", "-a", socket)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cmd.Process.Kill(); err != nil {
			t.Error(err)
		}
		if err := cmd.Wait(); err == nil {
			t.Error("agent unexpectedly exited")
		}
	}()
	var conn net.Conn
	end := time.Now().Add(30 * time.Second)
	for {
		var err error
		conn, err = net.DialTimeout("unix", socket, time.Second)
		if err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("isolated agent unavailable")
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer conn.Close()
	client := agent.NewClient(conn)
	count := func(want int) []byte {
		t.Helper()
		keys, err := client.List()
		if err != nil || len(keys) != want {
			t.Fatalf("agent contains %d entries, want %d", len(keys), want)
		}
		if want == 0 {
			return nil
		}
		return keys[0].Blob
	}
	count(0)
	run := func(op, anchor string, args ...string) error {
		request := slices.Concat([]string{"ssh", op, "wire-user", "--ca-url=" + origin, "--root=" + anchor}, args, service)
		c := exec.CommandContext(t.Context(), cli, request...)
		c.Env = os.Environ()
		return c.Run()
	}
	if err := run("login", root, "--issuer=baseline", "--provisioner-password-file="+pw); err != nil {
		t.Fatal("agent login failed")
	}
	saved := count(1)
	if _, err := os.Stat(filepath.Join(os.Getenv("BIGFOOTPATH"), "config", "identity.json")); err != nil {
		t.Fatal("login did not establish a default identity for the isolation test")
	}
	// The CLI must not offer the newly written, unscoped SDK default to
	// a TLS server. A client without an explicit service pair must fail.
	for _, args := range [][]string{
		{"ssh", "hosts"},
		{"ca", "health"},
		{"crl", "inspect", "--target-chain=" + filepath.Join(filepath.Dir(pw), "admin.crt"), "--ca=" + root, "--format=json"},
	} {
		request := append(args, "--ca-url="+origin, "--root="+root)
		if err := exec.CommandContext(t.Context(), cli, request...).Run(); err == nil {
			t.Errorf("%s accepted an ambient service identity", args[0])
		}
	}
	checkHost := slices.Concat([]string{"ssh", "check-host", "wire.example.org", "--verbose", "--ca-url=" + origin, "--root=" + root}, service)
	if output, err := exec.CommandContext(t.Context(), cli, checkHost...).Output(); err != nil || !bytes.Equal(bytes.TrimSpace(output), []byte("true")) {
		t.Error("authenticated CLI did not find the issued SSH host")
	}
	if err := run("logout", wrong); err == nil {
		t.Error("scoped logout accepted untrusted service")
	}
	if !bytes.Equal(saved, count(1)) {
		t.Fatal("agent entry changed after a failed trust check")
	}
	if err := run("logout", root); err != nil {
		t.Fatal("authenticated logout failed")
	}
	count(0)
}
