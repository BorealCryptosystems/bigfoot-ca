// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ra

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
)

func makeWebhookRoot(t *testing.T, dir string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Authorization root"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    root.NotBefore, NotAfter: root.NotAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	server, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, key)
	require.NoError(t, err)
	raw, err := x509.MarshalPKCS8PrivateKey(leafKey)
	require.NoError(t, err)
	write := func(file, kind string, data []byte) {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600))
	}
	write("cert.pem", "CERTIFICATE", server)
	write("key.pem", "PRIVATE KEY", raw)
	return encoding.EncodeToString(der)
}

func TestRAWebhookIntegration(t *testing.T) {
	receiver := os.Getenv("BIGFOOT_RA_POLICY_TEST")
	if receiver == "" {
		t.Skip("requires the isolated HTTPS policy receiver")
	}
	require.True(t, filepath.IsAbs(receiver))
	for _, point := range []string{"hook-allow", "hook-deny", "hook-timeout", "hook-kill", "hook-wrong-root", "hook-wrong-name", "invalid-template"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			root := makeWebhookRoot(t, dir)
			identity := uuid.NewString()
			rules := []map[string]string{{
				"authority": identity, "owner": "tenant", "module": "server",
				"provisioner": "interruption", "action": "ISSUE", "profile": "classic",
			}}
			if point == "hook-deny" {
				rules[0]["module"] = "other"
			}
			raw, err := json.Marshal(rules)
			require.NoError(t, err)
			policy := filepath.Join(dir, "policy.json")
			require.NoError(t, os.WriteFile(policy, raw, 0600))
			// A competing policy writer makes authorization wait after durable arrival.
			locked := point == "hook-timeout" || point == "hook-kill"
			f, err := os.OpenFile(policy, os.O_RDWR, 0)
			require.NoError(t, err)
			defer f.Close()
			if locked {
				require.NoError(t, syscall.Flock(int(f.Fd()), syscall.LOCK_EX))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			server := exec.CommandContext(ctx, "python3", "-B", receiver, "--cert", "cert.pem", "--key", "key.pem", "--port-file", "port", "--policy", "policy.json", "--journal", "journal.jsonl")
			server.Dir = dir
			// No database credentials are needed by the independent receiver.
			server.Env = []string{"PATH=" + os.Getenv("PATH")}
			require.NoError(t, server.Start())
			defer func() { cancel(); _ = server.Wait() }()
			// Bound process startup and synchronization independently of the decision deadline.
			const startup = 10 * time.Second
			read := func(name string) string {
				b, e := os.ReadFile(filepath.Join(dir, name))
				if e != nil && !errors.Is(e, os.ErrNotExist) {
					t.Fatal(e)
				}
				return strings.TrimSpace(string(b))
			}
			require.Eventually(t, func() bool { return read("port") != "" }, startup, 10*time.Millisecond)
			port, err := strconv.ParseUint(read("port"), 10, 16)
			require.NoError(t, err)
			host := "127.0.0.1"
			if point == "hook-wrong-name" {
				host = "localhost"
			}
			if point == "hook-wrong-root" {
				root = makeWebhookRoot(t, t.TempDir())
			}
			cut := interruption{
				Point: point, Directory: t.TempDir(), Identity: identity,
				Hook: &config.RAWebhook{
					URL:  "https://" + net.JoinHostPort(host, strconv.Itoa(int(port))) + "/authorize",
					Root: root, TimeoutSeconds: 2,
				},
			}
			if point == "hook-kill" {
				cut.Hook.TimeoutSeconds = 30
			}
			require.NoError(t, os.Chmod(cut.Directory, 0700))
			input, err := json.Marshal(cut)
			require.NoError(t, err)
			bin, err := os.Executable()
			require.NoError(t, err)
			cmd := exec.CommandContext(ctx, bin, "-test.run=^TestRAInterruption$")
			cmd.Env = append(os.Environ(), "BIGFOOT_RA_INTERRUPTION_CHILD=yes", "GORACE=halt_on_error=1 exitcode=66 atexit_sleep_ms=0")
			cmd.Stdin = bytes.NewReader(input)
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			require.NoError(t, cmd.Start())
			defer func() {
				if cmd.ProcessState == nil {
					cancel()
					_ = cmd.Wait()
				}
			}()
			if locked {
				require.Eventually(t, func() bool { return strings.Contains(read("journal.jsonl"), "ARRIVED") }, startup, 10*time.Millisecond)
				if point == "hook-kill" {
					require.NoError(t, cmd.Process.Kill())
				}
			}
			err = cmd.Wait()
			if point == "hook-kill" {
				require.Error(t, err)
				require.Equal(t, syscall.SIGKILL, cmd.ProcessState.Sys().(syscall.WaitStatus).Signal())
			} else if cmd.ProcessState.ExitCode() != interruptionExit {
				t.Fatalf("unexpected child exit: %v\n%s", err, out.Bytes())
			}
			if locked {
				require.NoError(t, syscall.Flock(int(f.Fd()), syscall.LOCK_UN))
			}
			switch point {
			case "hook-allow":
				checkInterruption(t, cut, "ISSUED", complete, 1)
			case "hook-kill":
				checkInterruption(t, cut, "PENDING", reserved, 0)
			default:
				checkInterruption(t, cut, "REJECTED", complete, 0)
			}
			if point == "invalid-template" || point == "hook-wrong-root" || point == "hook-wrong-name" {
				require.Empty(t, read("journal.jsonl"))
				return
			}
			require.Eventually(t, func() bool { return strings.Count(read("journal.jsonl"), "\n") == 1 }, startup, 10*time.Millisecond)
			proofData, err := os.ReadFile(filepath.Join(cut.Directory, "proof.json"))
			require.NoError(t, err)
			var proof recoveryProof
			require.NoError(t, json.Unmarshal(proofData, &proof))
			verdict := "ALLOW"
			if point == "hook-deny" {
				verdict = "DENY"
			}
			lines := strings.Split(read("journal.jsonl"), "\n")
			require.Len(t, lines, 2)
			for i, want := range []string{"ARRIVED", verdict} {
				var entry map[string]string
				require.NoError(t, json.Unmarshal([]byte(lines[i]), &entry))
				require.Equal(t, map[string]string{"operationID": proof.ID, "verdict": want}, entry)
			}
		})
	}
}

func TestRAWebhookBindings(t *testing.T) {
	const endpoint = "https://policy.example.test/authorize"
	hook := config.RAWebhook{URL: endpoint, Root: makeWebhookRoot(t, t.TempDir()), TimeoutSeconds: 1}
	_, err := hook.TrustRoot()
	require.NoError(t, err)
	for _, url := range []string{
		"http://a.test/decide", "https://a.test", "https://user@a.test/authorize",
		"https://a.test/a/../authorize", "https://a.test/%2fa", "https://a.test://authorize",
		"https://a.test:65536/authorize", "https://a.test:0/authorize", "https://a.test:/authorize",
		endpoint + "?token=x", endpoint + "#fragment",
	} {
		hook.URL = url
		_, err := hook.TrustRoot()
		require.Error(t, err, url)
	}
	hook.URL = endpoint
	for _, seconds := range []int{-1, 0, 61} {
		hook.TimeoutSeconds = seconds
		_, err := hook.TrustRoot()
		require.Error(t, err)
	}
	hook.TimeoutSeconds = 60
	hook.Root += "="
	_, err = hook.TrustRoot()
	require.Error(t, err)
	const ok = `{"operationID":"a","requestSHA256":"b","allow":true}`
	require.True(t, approved([]byte(ok), "a", "b"))
	require.False(t, approved([]byte(ok), "c", "b"))
	require.False(t, approved([]byte(ok), "a", "c"))
	for _, raw := range []string{
		ok + "{}", ok[:len(ok)-1] + `,"allow":true}`,
		strings.Replace(ok, "true", "false", 1), strings.Replace(ok, "true", "null", 1),
		strings.Replace(ok, "true", `"true"`, 1), strings.Replace(ok, "allow", "Allow", 1),
		ok[:len(ok)-1] + `,"other":true}`,
	} {
		require.False(t, approved([]byte(raw), "a", "b"))
	}
}
