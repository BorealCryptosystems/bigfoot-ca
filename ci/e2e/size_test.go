package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const configurationFileLimit = 36 << 20

// TestRealCASizeBoundary exercises the configuration limit through the built CA.
func TestRealCASizeBoundary(t *testing.T) {
	stepBin := os.Getenv("BIGFOOT_CLI_BIN")
	caBin := os.Getenv("BIGFOOT_CA_BIN")
	if stepBin == "" || caBin == "" {
		t.Fatal("binary paths are required")
	}
	dir := t.TempDir()
	stepPath := filepath.Join(dir, "step")
	passwordFile := filepath.Join(dir, "password")
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(passwordFile,
		[]byte(base64.RawStdEncoding.EncodeToString(password)), 0600); err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "BIGFOOTPATH="+stepPath, "TEMP="+dir, "TMP="+dir)
	run(t, env, stepBin, "ca init for size boundary",
		"ca", "init", "--deployment-type=standalone", "--name=bigfoot-size-boundary",
		"--dns=127.0.0.1", "--address="+address, "--provisioner=boundary",
		"--password-file="+passwordFile,
		"--provisioner-password-file="+passwordFile)

	configFile := filepath.Join(stepPath, "config", "ca.json")
	padJSONFile(t, configFile, configurationFileLimit)
	rootPEM, err := os.ReadFile(filepath.Join(stepPath, "certs", "root_ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("root certificate is invalid")
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    roots,
		}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	server := exec.CommandContext(ctx, caBin, configFile, "--password-file="+passwordFile)
	server.Env = env
	var serverOutput bytes.Buffer
	server.Stdout = &serverOutput
	server.Stderr = &serverOutput
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = server.Process.Kill()
			_ = server.Wait()
		}
	}()
	deadline := time.Now().Add(30 * time.Second)
	for {
		response, requestErr := client.Get("https://" + address + "/health")
		if requestErr == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("real CA did not accept config at limit: %v; output withheld (%d bytes)",
				requestErr, serverOutput.Len())
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = server.Process.Kill()
	_ = server.Wait()
	stopped = true
	t.Log("real CA accepted ca.json at 36 MiB and served health: PASS")

	padJSONFile(t, configFile, configurationFileLimit+1)
	pidfile := filepath.Join(dir, "oversized.pid")
	runExpectFailure(t, env, caBin, "real CA startup above size limit",
		"configuration exceeds the 36 MiB limit", configFile,
		"--password-file="+passwordFile, "--pidfile="+pidfile)
	if _, err := os.Stat(pidfile); !os.IsNotExist(err) {
		t.Fatalf("oversized configuration wrote a PID file: %v", err)
	}
	t.Log("real CA refused ca.json at 36 MiB + 1 byte before startup: PASS")
}

func padJSONFile(t *testing.T, path string, target int64) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > target {
		t.Fatal("initial configuration exceeds the test boundary")
	}
	block := bytes.Repeat([]byte{' '}, 64<<10)
	remaining := target - info.Size()
	for remaining > 0 {
		length := int64(len(block))
		if length > remaining {
			length = remaining
		}
		written, err := f.Write(block[:length])
		if err != nil {
			t.Fatal(err)
		}
		if int64(written) != length {
			t.Fatal(io.ErrShortWrite)
		}
		remaining -= length
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}
