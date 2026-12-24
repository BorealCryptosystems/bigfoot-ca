// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/templates"
	"golang.org/x/crypto/ssh"
)

func configureSSHBastion(t *testing.T, path string) {
	t.Helper()
	cfg, err := config.LoadConfiguration(path)
	if err != nil || cfg.SSH == nil {
		t.Fatal("missing SSH configuration")
	}
	cfg.SSH.Bastion = &config.Bastion{Hostname: "jump.example.org"}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
}

func exerciseSSHClients(t *testing.T, cli, dir, origin, root, password string, httpClient *http.Client) {
	t.Helper()
	must := func(stage string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("SSH %s: %T", stage, err)
		}
	}
	client, err := NewClient(origin, WithRootFile(root))
	must("client", err)
	verifySSHLifecycle(t, cli, dir, origin, root, password, httpClient, client, nil)
}

func verifySSHLifecycle(t *testing.T, cli, dir, origin, root, password string, httpClient *http.Client, client *Client, transport []string) {
	t.Helper()
	must := func(stage string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("SSH %s: %T", stage, err)
		}
	}
	const hostname = "wire.example.org"
	ctx := t.Context()
	roots, err := client.SSHRootsWithContext(ctx)
	must("roots", err)
	federation, err := client.SSHFederationWithContext(ctx)
	must("federation", err)
	if len(roots.HostKeys) != 1 || len(roots.UserKeys) != 1 ||
		len(federation.HostKeys) != 1 || len(federation.UserKeys) != 1 ||
		!bytes.Equal(roots.HostKeys[0].Marshal(), federation.HostKeys[0].Marshal()) ||
		!bytes.Equal(roots.UserKeys[0].Marshal(), federation.UserKeys[0].Marshal()) {
		t.Fatal("SSH trust mismatch")
	}
	for _, kind := range []string{"host", "user"} {
		data := map[string]string{templates.SSHTemplateVersionKey: "v2", "User": "tester", "StepPath": dir, "StepBasePath": dir, "Certificate": "host-cert.pub", "Key": "host", "GOOS": "linux"}
		result, err := client.SSHConfigWithContext(ctx, &api.SSHConfigRequest{Type: kind, Data: data})
		must("templates", err)
		if kind == "host" && (len(result.HostTemplates) == 0 || len(result.UserTemplates) > 0) ||
			kind == "user" && (len(result.UserTemplates) == 0 || len(result.HostTemplates) > 0) {
			t.Fatal("wrong SSH template selection")
		}
		for _, selector := range []string{"", "other"} {
			payload := map[string]any{"data": data}
			if selector != "" {
				payload["type"] = selector
			}
			body, err := json.Marshal(payload)
			must("configuration request", err)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/ssh/config/"+kind, bytes.NewReader(body))
			must("route selector", err)
			req.Header.Set("Content-Type", "application/json")
			resp, err := httpClient.Do(req)
			must("route configuration", err)
			raw, err := io.ReadAll(io.LimitReader(resp.Body, config.MaxConfigurationFileSize+1))
			must("route body", err)
			must("close response", resp.Body.Close())
			if selector != "" {
				if resp.StatusCode != http.StatusBadRequest {
					t.Fatal("conflicting template selector accepted")
				}
				continue
			}
			expected, err := json.Marshal(result)
			must("expected configuration", err)
			if resp.StatusCode != http.StatusOK || !bytes.Equal(bytes.TrimSpace(raw), expected) {
				t.Fatal("SSH template routes disagree")
			}
		}
	}
	for _, host := range []string{hostname, "JUMP.example.org"} {
		jump, err := client.SSHBastionWithContext(ctx, &api.SSHBastionRequest{Hostname: host})
		must("bastion", err)
		if host == hostname && (jump.Bastion == nil || jump.Bastion.Hostname != "jump.example.org") ||
			host != hostname && jump.Bastion != nil {
			t.Fatal("SSH bastion mismatch or recursion")
		}
	}
	run := func(op string, args ...string) error {
		issuer := "sshpop"
		if op == "certificate" {
			issuer = "baseline"
		}
		command := append([]string{"ssh", op}, args...)
		command = append(command, "--ca-url="+origin, "--root="+root, "--issuer="+issuer, "--provisioner-password-file="+password)
		if op != "revoke" {
			command = append(command, "--password-file="+password)
		}
		return exec.CommandContext(ctx, cli, append(command, transport...)...).Run()
	}
	parse := func(name string) *ssh.Certificate {
		t.Helper()
		data, err := os.ReadFile(name)
		must("certificate", err)
		key, _, _, _, err := ssh.ParseAuthorizedKey(data)
		must("parse certificate", err)
		cert, ok := key.(*ssh.Certificate)
		if !ok || cert.CertType != ssh.HostCert || !bytes.Equal(cert.SignatureKey.Marshal(), roots.HostKeys[0].Marshal()) {
			t.Fatal("SSH signing authority mismatch")
		}
		checker := ssh.CertChecker{}
		must("check signature and principal", checker.CheckCert(hostname, cert))
		return cert
	}
	file := filepath.Join(dir, "host")
	must("issue", run("certificate", hostname, file, "--host", "--no-agent"))
	issued := parse(file + "-cert.pub")
	hosts, err := client.SSHGetHostsWithContext(ctx)
	must("inventory", err)
	if len(hosts.Hosts) != 1 || hosts.Hosts[0].Hostname != hostname {
		t.Fatal("host inventory mismatch")
	}
	for _, name := range []string{hostname, "absent.example.org"} {
		found, err := client.SSHCheckHostWithContext(ctx, name, "")
		must("check host", err)
		if found.Exists != (name == hostname) {
			t.Fatal("host check does not match inventory")
		}
	}
	listing, err := exec.CommandContext(ctx, cli, append([]string{"ssh", "hosts", "--ca-url=" + origin, "--root=" + root}, transport...)...).Output()
	must("CLI inventory", err)
	if !strings.Contains(string(listing), hostname) {
		t.Fatal("CLI did not list issued host")
	}
	for _, mode := range []string{"--roots", "--federation"} {
		args := []string{"ssh", "config", mode, "--host", "--ca-url=" + origin, "--root=" + root}
		out, err := exec.CommandContext(ctx, cli, append(args, transport...)...).Output()
		must("CLI host trust", err)
		if !bytes.Equal(bytes.TrimSpace(out), bytes.TrimSpace(ssh.MarshalAuthorizedKey(roots.HostKeys[0].PublicKey))) {
			t.Fatal("CLI returned a different SSH trust anchor")
		}
	}
	renewed := filepath.Join(dir, "renewed.pub")
	must("renew", run("renew", file+"-cert.pub", file, "--out="+renewed))
	next := parse(renewed)
	if issued.Serial == next.Serial || !bytes.Equal(issued.Key.Marshal(), next.Key.Marshal()) {
		t.Fatal("renewal changed the key or reused the serial")
	}
	rekey := filepath.Join(dir, "new")
	must("rekey", run("rekey", renewed, file, "--out="+rekey))
	last := parse(rekey + "-cert.pub")
	if last.Serial == next.Serial || bytes.Equal(next.Key.Marshal(), last.Key.Marshal()) {
		t.Fatal("rekey reused key or serial")
	}
	must("revoke", run("revoke", "--sshpop-cert="+rekey+"-cert.pub", "--sshpop-key="+rekey))
	if run("renew", rekey+"-cert.pub", rekey, "--out="+filepath.Join(dir, "invalid")) == nil {
		t.Fatal("revoked SSH host renewed")
	}
	t.Log("SSH trust, bastion, templates, host inventory and complete host lifecycle verified")
}
