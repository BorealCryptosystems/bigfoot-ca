// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func mtcLabFixture(t *testing.T) (mtcLabConfig, *x509.CertPool,
	tls.Certificate, tls.Certificate,
) {
	t.Helper()
	dir := t.TempDir()
	root, rootKey := mtcTestRoot(t)
	server := mtcTestTLSIdentity(t, root, rootKey, 41,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	guardClient := mtcTestTLSIdentity(t, root, rootKey, 42,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	mirrorClient := mtcTestTLSIdentity(t, root, rootKey, 43,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	serverCert, serverKey := writeMTCIdentity(t, dir, "server", server)
	guardCert, _ := writeMTCIdentity(t, dir, "guard-client", guardClient)
	mirrorCert, _ := writeMTCIdentity(t, dir, "mirror-client", mirrorClient)
	rootPath := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: root.Raw,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := pemutil.Serialize(mirrorKey,
		pemutil.WithPassword([]byte("password")))
	if err != nil {
		t.Fatal(err)
	}
	mirrorKeyPath := filepath.Join(dir, "mirror-key.pem")
	if err := os.WriteFile(mirrorKeyPath, pem.EncodeToMemory(encoded), 0600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return mtcLabConfig{
		Laboratory:       true,
		Role:             "guard",
		Address:          "127.0.0.1:0",
		CAID:             []byte{1},
		MirrorID:         []byte{2},
		LogNumber:        1,
		CAPublic:         caKey.Public().(*mldsa.PublicKey).Bytes(),
		MirrorPublic:     mirrorKey.Public().(*mldsa.PublicKey).Bytes(),
		ServerCert:       serverCert,
		ServerKey:        serverKey,
		ClientRoot:       rootPath,
		GuardClientCert:  guardCert,
		MirrorClientCert: mirrorCert,
		GuardPath:        filepath.Join(dir, "guard.db"),
		MirrorLogPath:    filepath.Join(dir, "mirror-log.db"),
		MirrorStatePath:  filepath.Join(dir, "mirror-state.db"),
		MirrorSigningKey: mirrorKeyPath,
		MaxReservations:  8,
		MaxEntries:       8,
		MaxBatch:         2,
		MaxBodyBytes:     256 << 10,
		MaxConcurrent:    2,
		ReadHeaderTime:   "2s",
		ReadTime:         "5s",
		WriteTime:        "5s",
		IdleTime:         "5s",
		ShutdownTime:     "2s",
	}, roots, guardClient, mirrorClient
}

func TestMTCLaboratoryServiceConfigRefusals(t *testing.T) {
	cfg, _, _, _ := mtcLabFixture(t)
	for _, change := range []struct {
		name string
		edit func(*mtcLabConfig)
	}{
		{"nonlocal listener", func(c *mtcLabConfig) { c.Address = "0.0.0.0:8443" }},
		{"remote server name", func(c *mtcLabConfig) { c.ServerName = "service.example.test" }},
		{"hostname listener", func(c *mtcLabConfig) { c.Address = "localhost:8443" }},
		{"missing role", func(c *mtcLabConfig) { c.Role = "" }},
		{"missing guard store", func(c *mtcLabConfig) { c.GuardPath = "" }},
		{"shared identities", func(c *mtcLabConfig) { c.MirrorID = c.CAID }},
		{"shared keys", func(c *mtcLabConfig) { c.MirrorPublic = c.CAPublic }},
		{"zero deadline", func(c *mtcLabConfig) { c.ReadTime = "0s" }},
		{"missing mirror key", func(c *mtcLabConfig) { c.Role = "mirror"; c.MirrorSigningKey = "" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			invalid := cfg
			change.edit(&invalid)
			if _, err := invalid.validate(); err == nil {
				t.Fatal("invalid laboratory configuration accepted")
			}
		})
	}
	remote := cfg
	remote.Laboratory = false
	remote.Address = "0.0.0.0:8443"
	remote.ServerName = "localhost"
	if _, err := remote.validate(); err != nil {
		t.Fatalf("nonlocal MTC service configuration rejected: %v", err)
	}
	remote.ServerName = ""
	if _, err := remote.validate(); err == nil {
		t.Fatal("wildcard MTC service without server name accepted")
	}
	remote.ServerName = "wrong.example.test"
	if _, err := openMTCLabService(remote, []byte("password")); err == nil {
		t.Fatal("MTC service accepted a server certificate for another name")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "service.json")
	for _, value := range [][]byte{
		[]byte(`{"laboratory":true,"laboratory":false}`),
		[]byte(`{"role":"guard","ROLE":"mirror"}`),
		[]byte(`{"unknown":1}`),
		[]byte(`null`),
		[]byte(`{} {}`),
	} {
		if err := os.WriteFile(path, value, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadMTCLabConfig(path); err == nil {
			t.Fatalf("ambiguous configuration accepted: %s", value)
		}
	}
	plainDER, err := x509.MarshalPKCS8PrivateKey(mustMTCKey(t))
	if err != nil {
		t.Fatal(err)
	}
	plainPath := filepath.Join(dir, "plain-mirror.pem")
	if err := os.WriteFile(plainPath, pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: plainDER,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mtcLabMirrorSigner(plainPath, []byte("password"),
		"oid/1.3.6.1.4.1.32473.2", mustMTCKey(t).Public()); err == nil {
		t.Fatal("plaintext mirror signing key accepted")
	}
}

func TestMTCPublicMirrorConfiguration(t *testing.T) {
	cfg, _, _, _ := mtcLabFixture(t)
	cfg.Role = "mirror"
	cfg.Public = &mtcMirrorPublicConfig{
		PrefixURL:         "https://mirror.example.test/c2sp",
		Address:           "127.0.0.1:8444",
		ServerCert:        cfg.ServerCert,
		ServerKey:         cfg.ServerKey,
		MaxResponseBytes:  1 << 20,
		MaxConcurrent:     2,
		MaxCheckpointAge:  "2m",
		PromotionInterval: "30s",
		ReadHeaderTime:    "2s",
		ReadTime:          "5s",
		WriteTime:         "5s",
		IdleTime:          "5s",
	}
	if _, err := cfg.validate(); err != nil {
		t.Fatalf("public mirror configuration rejected: %v", err)
	}
	private := cfg
	private.Role = "guard"
	if _, err := private.validate(); err == nil {
		t.Fatal("public mirror listener accepted on guard service")
	}
	shared := cfg
	public := *cfg.Public
	public.Address = cfg.Address
	shared.Public = &public
	if _, err := shared.validate(); err == nil {
		t.Fatal("shared public and private listener accepted")
	}
	stale := cfg
	public = *cfg.Public
	public.PromotionInterval = public.MaxCheckpointAge
	stale.Public = &public
	if _, err := stale.validate(); err == nil {
		t.Fatal("public mirror promotion cannot precede expiry")
	}
}

func TestMTCServiceNonLocalWildcardRequiresMutualTLS(t *testing.T) {
	cfg, roots, guardClient, mirrorClient := mtcLabFixture(t)
	cfg.Laboratory = false
	cfg.Address = "0.0.0.0:0"
	cfg.ServerName = "localhost"
	service, err := openMTCLabService(cfg, []byte("password"))
	if err != nil {
		t.Fatal(err)
	}
	defer service.closeStore()
	defer service.server.Close()
	bound, ok := service.listener.Addr().(*net.TCPAddr)
	if !ok || !bound.IP.IsUnspecified() {
		t.Fatalf("nonlocal listener did not bind all IPv4 interfaces: %v",
			service.listener.Addr())
	}
	finished := make(chan error, 1)
	go func() {
		finished <- service.server.Serve(tls.NewListener(service.listener,
			service.server.TLSConfig))
	}()
	url := fmt.Sprintf("https://127.0.0.1:%d/internal/mtc/guard/latest",
		bound.Port)
	for _, check := range []struct {
		name     string
		identity *tls.Certificate
		want     int
	}{
		{name: "guard", identity: &guardClient, want: http.StatusOK},
		{name: "mirror", identity: &mirrorClient, want: http.StatusForbidden},
		{name: "anonymous"},
	} {
		t.Run(check.name, func(t *testing.T) {
			clientTLS := &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    roots,
				ServerName: "localhost",
			}
			if check.identity != nil {
				clientTLS.Certificates = []tls.Certificate{*check.identity}
			}
			transport := &http.Transport{TLSClientConfig: clientTLS}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			response, requestErr := client.Get(url)
			if check.identity == nil {
				if requestErr == nil {
					response.Body.Close()
					t.Fatal("MTC service accepted a client without a certificate")
				}
				return
			}
			if requestErr != nil {
				t.Fatal(requestErr)
			}
			defer response.Body.Close()
			if response.StatusCode != check.want {
				t.Fatalf("status = %d, want %d", response.StatusCode,
					check.want)
			}
		})
	}
	if err := service.server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err != nil && err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

func mustMTCKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestMTCLaboratoryServicesUseDistinctMTLSRoles(t *testing.T) {
	cfg, roots, guardClient, mirrorClient := mtcLabFixture(t)
	for _, role := range []string{"guard", "mirror"} {
		t.Run(role, func(t *testing.T) {
			selected := cfg
			selected.Role = role
			service, err := openMTCLabService(selected, []byte("password"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = service.server.Close()
				_ = service.closeStore()
			})
			finished := make(chan error, 1)
			go func() {
				finished <- service.server.Serve(tls.NewListener(
					service.listener, service.server.TLSConfig))
			}()
			path := "/internal/mtc/guard/latest"
			if role == "mirror" {
				path = "/internal/mtc/mirror/state"
			}
			for _, client := range []struct {
				identity tls.Certificate
				want     int
			}{
				{guardClient, http.StatusOK},
				{mirrorClient, http.StatusForbidden},
			} {
				if role == "mirror" {
					client.want = http.StatusOK
					if bytes.Equal(client.identity.Certificate[0], guardClient.Certificate[0]) {
						client.want = http.StatusForbidden
					}
				}
				transport := &http.Transport{TLSClientConfig: &tls.Config{
					MinVersion:   tls.VersionTLS13,
					RootCAs:      roots,
					Certificates: []tls.Certificate{client.identity},
				}}
				httpClient := &http.Client{Transport: transport,
					Timeout: 3 * time.Second}
				response, err := httpClient.Get("https://" +
					service.listener.Addr().String() + path)
				if err != nil {
					t.Fatal(err)
				}
				if response.StatusCode != client.want {
					t.Fatalf("role %s: status %d, want %d", role,
						response.StatusCode, client.want)
				}
				_ = response.Body.Close()
				transport.CloseIdleConnections()
			}
			if err := service.server.Close(); err != nil {
				t.Fatal(err)
			}
			<-finished
			if err := service.closeStore(); err != nil {
				t.Fatal(err)
			}
			reopened, err := openMTCLabService(selected,
				[]byte("password"))
			if err != nil {
				t.Fatalf("service cannot reopen its durable store: %v", err)
			}
			_ = reopened.server.Close()
			if err := reopened.closeStore(); err != nil {
				t.Fatal(err)
			}
		})
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "service.json")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if parsed, err := loadMTCLabConfig(path); err != nil || parsed.Role != cfg.Role {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestRunMTCLaboratoryServiceDrainsAndReopens(t *testing.T) {
	cfg, roots, guardClient, _ := mtcLabFixture(t)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Address = probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "guard.json")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		finished <- RunMTCLaboratoryService(ctx, path, []byte("password"))
	}()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      roots,
		Certificates: []tls.Certificate{guardClient},
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	url := "https://" + cfg.Address + "/internal/mtc/guard/latest"
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, requestErr := client.Get(url)
		if requestErr == nil {
			_ = response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatalf("guard returned %d", response.StatusCode)
			}
			break
		}
		select {
		case err := <-finished:
			t.Fatalf("service ended before it was ready: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("guard did not start: %v", requestErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("guard did not stop after cancellation")
	}
	reopened, err := openMTCLabService(cfg, []byte("password"))
	if err != nil {
		t.Fatalf("guard store remained locked after shutdown: %v", err)
	}
	_ = reopened.server.Close()
	if err := reopened.closeStore(); err != nil {
		t.Fatal(err)
	}
}

// Set BIGFOOT_MTC_SERVICE_BINARY to a freshly built bigfoot-ca executable.
// This integration test runs the actual command, TLS listener and bbolt store
// in a separate OS process, then checks an abrupt restart on the same store.
func TestMTCServiceExecutableNonLocal(t *testing.T) {
	binary := os.Getenv("BIGFOOT_MTC_SERVICE_BINARY")
	if binary == "" {
		t.Skip("BIGFOOT_MTC_SERVICE_BINARY is not set")
	}
	cfg, roots, guardClient, mirrorClient := mtcLabFixture(t)
	work := t.TempDir()
	passwordPath := filepath.Join(work, "password.txt")
	if err := os.WriteFile(passwordPath, []byte("password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"guard", "mirror"} {
		t.Run(role, func(t *testing.T) {
			selected := cfg
			selected.Role = role
			selected.Laboratory = false
			selected.ServerName = "localhost"
			probe, err := net.Listen("tcp", "0.0.0.0:0")
			if err != nil {
				t.Fatal(err)
			}
			selected.Address = probe.Addr().String()
			_, servicePort, err := net.SplitHostPort(selected.Address)
			if err != nil {
				t.Fatal(err)
			}
			_ = probe.Close()
			encoded, err := json.Marshal(selected)
			if err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(work, role+".json")
			if err := os.WriteFile(configPath, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			identity := guardClient
			path := "/internal/mtc/guard/latest"
			if role == "mirror" {
				identity = mirrorClient
				path = "/internal/mtc/mirror/state"
			}
			transport := &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      roots,
				Certificates: []tls.Certificate{identity},
			}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: time.Second}
			url := "https://" + net.JoinHostPort("localhost", servicePort) + path
			for attempt := 0; attempt < 2; attempt++ {
				cmd := exec.Command(binary, "mtc-service", configPath,
					"--password-file", passwordPath)
				cmd.Env = append(os.Environ(), "BIGFOOTPATH="+work)
				var output mtcTestOutput
				cmd.Stdout = &output
				cmd.Stderr = &output
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				finished := make(chan error, 1)
				go func() { finished <- cmd.Wait() }()
				t.Cleanup(func() { _ = cmd.Process.Kill() })
				// Loading the executable from the NAS took 4.51 seconds in
				// the local preflight; this is a supervision bound, not an SLA.
				deadline := time.Now().Add(15 * time.Second)
				for {
					response, requestErr := client.Get(url)
					if requestErr == nil {
						_ = response.Body.Close()
						if response.StatusCode != http.StatusOK {
							t.Fatalf("service returned %d: %s", response.StatusCode,
								output.String())
						}
						break
					}
					select {
					case err := <-finished:
						t.Fatalf("service process exited: %v: %s", err,
							output.String())
					default:
					}
					if time.Now().After(deadline) {
						t.Fatalf("service did not start: %v: %s", requestErr,
							output.String())
					}
					time.Sleep(10 * time.Millisecond)
				}
				if err := cmd.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				<-finished
			}
		})
	}
}

type mtcTestOutput struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (o *mtcTestOutput) Write(data []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.data.Write(data)
}

func (o *mtcTestOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.data.String()
}
