// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package transport_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	. "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/worker"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type processInput struct {
	Role        string
	Dir         string
	Origin      string
	CAName      string
	ServerChain [][]byte
	ServerKey   []byte
	ClientRoot  []byte
	Roles       RoleFingerprints
	CAPublic    []byte
	MirrorSeed  []byte
}

// TestTransportServiceProcess is invoked only in a child test binary. It runs the
// actual guard or mirror handler and bbolt store in a separate OS process.
func TestTransportServiceProcess(t *testing.T) {
	if os.Getenv("BIGFOOT_TEST_MTC_TRANSPORT_CHILD") != "1" {
		return
	}
	if err := serveTransportProcess(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func serveTransportProcess() error {
	var input processInput
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		return err
	}
	private, err := x509.ParsePKCS8PrivateKey(input.ServerKey)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	root, err := x509.ParseCertificate(input.ClientRoot)
	if err != nil {
		return err
	}
	pool.AddCert(root)
	serverCert := tls.Certificate{
		Certificate: input.ServerChain,
		PrivateKey:  private,
	}
	var handler http.Handler
	var closeStore func() error
	limits := Limits{MaxBodyBytes: 8192, MaxConcurrent: 2}
	switch input.Role {
	case "guard":
		store, openErr := guard.Open(filepath.Join(input.Dir, "guard.db"), input.Origin, 3)
		if openErr != nil {
			return openErr
		}
		closeStore = store.Close
		handler, err = NewGuardHandler(store, input.Roles, limits)
	case "mirror":
		caPublic, parseErr := mldsa.NewPublicKey(mldsa.MLDSA44(), input.CAPublic)
		if parseErr != nil {
			return parseErr
		}
		mirrorKey, parseErr := mldsa.NewPrivateKey(mldsa.MLDSA44(), input.MirrorSeed)
		if parseErr != nil {
			return parseErr
		}
		signer, parseErr := cosign.NewSigner("oid/1.3.6.1.4.1.32473.2", mirrorKey)
		if parseErr != nil {
			return parseErr
		}
		replica, openErr := mirror.Open(filepath.Join(input.Dir, "mirror-log.db"),
			filepath.Join(input.Dir, "mirror-state.db"), input.Origin,
			input.CAName, caPublic, signer, 3, 3)
		if openErr != nil {
			return openErr
		}
		closeStore = replica.Close
		handler, err = NewMirrorHandler(replica, input.Roles, limits)
	default:
		return errors.New("unknown test service role")
	}
	if err != nil {
		_ = closeStore()
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = closeStore()
		return err
	}
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		IdleTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pool,
		},
	}
	fmt.Fprintln(os.Stdout, "https://"+listener.Addr().String())
	err = server.Serve(tls.NewListener(listener, server.TLSConfig))
	_ = closeStore()
	return err
}

type runningService struct {
	cmd    *exec.Cmd
	stderr *bytes.Buffer
	url    string
}

func startTransportService(t *testing.T, input processInput) *runningService {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-test.run=^TestTransportServiceProcess$")
	cmd.Env = append(os.Environ(), "BIGFOOT_TEST_MTC_TRANSPORT_CHILD=1")
	cmd.Stdin = bytes.NewReader(data)
	stderr := new(bytes.Buffer)
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		_ = cmd.Wait()
		t.Fatalf("service startup: %v; %s", scanner.Err(), stderr.String())
	}
	address := scanner.Text()
	if !strings.HasPrefix(address, "https://127.0.0.1:") {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("invalid service address: %q", address)
	}
	return &runningService{cmd: cmd, stderr: stderr, url: address}
}

func (service *runningService) stop(t *testing.T) {
	t.Helper()
	if service == nil || service.cmd == nil || service.cmd.Process == nil {
		return
	}
	if err := service.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := service.cmd.Wait(); err == nil {
		t.Fatal("killed service exited successfully")
	}
	service.cmd = nil
}

func TestWorkerAcrossIndependentProcessesAndMirrorRestart(t *testing.T) {
	dir := t.TempDir()
	origin := "oid/1.3.6.1.4.1.32473.1.0.0"
	caName := "oid/1.3.6.1.4.1.32473.1"
	pool, serverCert, guardCert, mirrorCert := TLSFixture(t)
	serverKey, err := x509.MarshalPKCS8PrivateKey(serverCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := cosign.NewSigner(caName, caKey)
	if err != nil {
		t.Fatal(err)
	}
	mirrorKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	root := serverCert.Certificate[1]
	base := processInput{
		Dir: dir, Origin: origin, CAName: caName,
		ServerChain: serverCert.Certificate, ServerKey: serverKey,
		ClientRoot: root, CAPublic: caSigner.Public().Bytes(),
		MirrorSeed: mirrorKey.Bytes(),
		Roles: RoleFingerprints{
			Guard:  sha256.Sum256(guardCert.Certificate[0]),
			Mirror: sha256.Sum256(mirrorCert.Certificate[0]),
		},
	}
	guardInput := base
	guardInput.Role = "guard"
	guardService := startTransportService(t, guardInput)
	defer func() {
		if guardService.cmd != nil {
			guardService.stop(t)
		}
	}()
	lockedPayload, err := json.Marshal(guardInput)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	lockContext, cancelLock := context.WithTimeout(context.Background(),
		5*time.Second)
	defer cancelLock()
	secondGuard := exec.CommandContext(lockContext, binary,
		"-test.run=^TestTransportServiceProcess$")
	secondGuard.Env = append(os.Environ(), "BIGFOOT_TEST_MTC_TRANSPORT_CHILD=1")
	secondGuard.Stdin = bytes.NewReader(lockedPayload)
	startLocked := time.Now()
	lockedOutput, err := secondGuard.CombinedOutput()
	if err == nil || lockContext.Err() != nil ||
		!bytes.Contains(lockedOutput, []byte("timeout")) ||
		time.Since(startLocked) > 5*time.Second {
		t.Fatalf("second guard process was not refused promptly: %v, %q",
			err, lockedOutput)
	}
	mirrorInput := base
	mirrorInput.Role = "mirror"
	mirrorService := startTransportService(t, mirrorInput)
	defer func() {
		if mirrorService.cmd != nil {
			mirrorService.stop(t)
		}
	}()
	client := func(url string, cert tls.Certificate) *Client {
		rpc, clientErr := NewClient(url, &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{cert},
		}, ClientOptions{
			Timeout: 5 * time.Second, MaxRequestBytes: 8192,
			MaxResponseBytes: 8192,
		})
		if clientErr != nil {
			t.Fatal(clientErr)
		}
		return rpc
	}
	guardClient := GuardClient{RPC: client(guardService.url, guardCert)}
	mirrorPublic := mirrorKey.PublicKey()
	mirrorClient := MirrorClient{
		RPC:    client(mirrorService.url, mirrorCert),
		Origin: origin, PublicKey: mirrorPublic,
	}
	journal, err := ledger.Open(filepath.Join(dir, "ca-log.db"), origin, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = journal.Close() }()
	view, err := cosign.OpenView(filepath.Join(dir, "ca-view.db"),
		origin, caSigner, guardClient)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = view.Close() }()
	w, err := worker.New(journal, view, guardClient, mirrorClient,
		caSigner.Public(), mirrorPublic, 3)
	if err != nil {
		t.Fatal(err)
	}
	appendEntry := func(id byte) {
		entry, marshalErr := merkle.MarshalLogEntry(merkle.LogEntry{
			Type: 1, Data: []byte{id},
		})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		var requestID [32]byte
		requestID[0] = id
		if _, appendErr := journal.Append(requestID, entry); appendErr != nil {
			t.Fatal(appendErr)
		}
	}
	appendEntry(1)
	if progressed, stepErr := w.Step(context.Background()); stepErr != nil || !progressed {
		t.Fatalf("first checkpoint: %v, %v", progressed, stepErr)
	}
	mirrorService.stop(t)
	mirrorService = startTransportService(t, mirrorInput)
	mirrorClient.RPC = client(mirrorService.url, mirrorCert)
	w, err = worker.New(journal, view, guardClient, mirrorClient,
		caSigner.Public(), mirrorPublic, 3)
	if err == nil {
		t.Fatal("second active worker accepted")
	}
	if err := view.Close(); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err = ledger.Open(filepath.Join(dir, "ca-log.db"), origin, 3)
	if err != nil {
		t.Fatal(err)
	}
	view, err = cosign.OpenView(filepath.Join(dir, "ca-view.db"),
		origin, caSigner, guardClient)
	if err != nil {
		t.Fatal(err)
	}
	w, err = worker.New(journal, view, guardClient, mirrorClient,
		caSigner.Public(), mirrorPublic, 3)
	if err != nil {
		t.Fatal(err)
	}
	appendEntry(2)
	if progressed, stepErr := w.Step(context.Background()); stepErr != nil || !progressed {
		t.Fatalf("checkpoint after mirror restart: %v, %v", progressed, stepErr)
	}
	published, err := journal.Published()
	if err != nil || published.Size != 2 {
		t.Fatalf("publication after restart: %v, %v", published, err)
	}
}
