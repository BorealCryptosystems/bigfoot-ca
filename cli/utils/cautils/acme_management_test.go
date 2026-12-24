package cautils

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// The lifecycle fixture owns a real provisioner and two distinct accounts.
// Never disable the account used for the remaining lifecycle cases.
func checkMaintenanceCommands(t *testing.T, binary string, common, trusted []string, cert, key string, rotation *rotationInterruption) {
	t.Helper()
	run := func(ok bool, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, append([]string{"ca", "acme"}, args...)...)
		out, err := cmd.Output()
		if !ok && args[0] == "account" && args[1] == "rotate-key" && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 4) {
			t.Fatal("lost key change response must have unknown outcome")
		}
		if (err == nil) != ok {
			if exit, yes := err.(*exec.ExitError); yes {
				t.Fatalf("%s %s: %v %.240s", args[0], args[1], err, exit.Stderr)
			}
			t.Fatalf("unexpected result of %s %s", args[0], args[1])
		}
		return out
	}
	invoke := func(ok bool, files []string, category, op string, args ...string) []byte {
		t.Helper()
		command := append([]string{category, op}, files...)
		return run(ok, append(command, args...)...)
	}
	// Both the certificate and reference were installed by the real client.
	var snapshot struct {
		Status         string
		Authorizations []string
		Certificate    string
	}
	data := invoke(true, common, "order", "show", "--order-file", cert+".order")
	if json.Unmarshal(data, &snapshot) != nil || snapshot.Status != "valid" || len(snapshot.Authorizations) == 0 || snapshot.Certificate == "" {
		t.Fatal("incomplete order")
	}
	data = invoke(true, common, "order", "list")
	var orders struct{ Orders []string }
	if json.Unmarshal(data, &orders) != nil || orders.Orders == nil {
		t.Fatal("invalid order list")
	}
	ref := filepath.Join(t.TempDir(), "authorization")
	for _, url := range snapshot.Authorizations {
		if err := os.WriteFile(ref, []byte(url), 0600); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(invoke(true, common, "authorization", "show", "--authorization-file", ref), []byte("valid")) {
			t.Fatal("authorization is not valid")
		}
	}
	invoke(true, trusted, "order", "retrieve", "--order-file", cert+".order", "--provisioner", "pop-acme", "--kty", "ML-KEM-512", "127.0.0.1", cert+".again", key)
	original, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(cert + ".again")
	if err != nil || !bytes.Equal(original, restored) {
		t.Fatal("retrieved chain differs")
	}
	var ari struct {
		Available bool
		CertID    string
		NextCheck time.Time
	}
	leaf, err := readKEMCertificateBundle(cert)
	if err != nil {
		t.Fatal(err)
	}
	id, err := acme.ARIIdentifier(leaf[0])
	if err != nil {
		t.Fatal(err)
	}
	response := run(true, "renewal-info", "--json", "--acme", common[1], "--root", common[3], cert)
	if json.Unmarshal(response, &ari) != nil || !ari.Available || ari.CertID != id || ari.NextCheck.IsZero() {
		t.Fatal("incorrect ARI result")
	}
	second := append([]string(nil), common...)
	second[5] = filepath.Join(t.TempDir(), "other.jwe")
	_, err = OpenOrCreateKEMACMEAccount(second[1], second[5], second[7], jose.ES256, nil, ca.WithNoDefaultIdentity(), ca.WithRootFile(second[3]))
	if err != nil {
		t.Fatal(err)
	}
	invoke(false, second, "order", "show", "--order-file", cert+".order")
	invoke(false, second, "authorization", "deactivate", "--authorization-file", ref)
	if !bytes.Contains(invoke(true, common, "authorization", "show", "--authorization-file", ref), []byte("valid")) {
		t.Fatal("other account changed authorization")
	}
	if !bytes.Contains(invoke(true, common, "authorization", "deactivate", "--authorization-file", ref), []byte("deactivated")) {
		t.Fatal("authorization not deactivated")
	}
	if !bytes.Contains(invoke(true, common, "authorization", "show", "--authorization-file", ref), []byte("deactivated")) {
		t.Fatal("deactivation not durable")
	}
	if !bytes.Contains(invoke(true, common, "order", "show", "--order-file", cert+".order"), []byte(snapshot.Certificate)) {
		t.Fatal("committed certificate lost after authorization deactivation")
	}
	invoke(true, second, "account", "update", "--contact", "mailto:ops@example.test")
	if !bytes.Contains(invoke(true, second, "account", "show"), []byte("ops@example.test")) {
		t.Fatal("missing contact update")
	}
	next := second[5] + ".next"
	invoke(true, second, "account", "rotate-key", "--new-account-file", next)
	invoke(false, second, "account", "show")
	second[5] = next
	invoke(true, second, "account", "show")
	rotation.drop.Store(true)
	pending := next + ".pending"
	invoke(false, second, "account", "rotate-key", "--new-account-file", pending)
	if rotation.drop.Load() || rotation.calls.Load() != 2 {
		t.Fatal("missing or repeated key change")
	}
	invoke(false, second, "account", "show")
	second[5] = pending
	invoke(true, second, "account", "show")
	if rotation.calls.Load() != 2 {
		t.Fatal("read retried a key change")
	}
	// Windows cannot deliver os.Interrupt to an individual child. Its
	// lost-response path above still exercises the same persistent receipt.
	if runtime.GOOS != "windows" {
		interrupted := pending + ".interrupted"
		rotation.interruptAfterCommit(t, binary, second, interrupted)
		invoke(false, second, "account", "show")
		second[5] = interrupted
		invoke(true, second, "account", "show")
		if rotation.calls.Load() != 3 {
			t.Fatal("interrupted rollover was replayed during recovery")
		}
	}
	if !bytes.Contains(invoke(true, second, "account", "deactivate"), []byte("deactivated")) {
		t.Fatal("deactivation not confirmed")
	}
}

// Discard the response only after the actual ACME handler has processed the
// change. The next request is authenticated with the staged key.
type rotationInterruption struct {
	drop  atomic.Bool
	calls atomic.Int32
	pause atomic.Pointer[rotationPause]
}

type rotationPause struct {
	committed chan struct{}
	release   chan struct{}
}

func (p *rotationInterruption) interruptAfterCommit(t *testing.T, binary string, files []string, destination string) {
	t.Helper()
	pause := &rotationPause{committed: make(chan struct{}), release: make(chan struct{})}
	defer close(pause.release)
	p.pause.Store(pause)
	args := append([]string{"ca", "acme", "account", "rotate-key"}, files...)
	// The normal SDK request ceiling also bounds this fault injection.
	ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, binary, append(args, "--new-account-file", destination)...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-pause.committed:
	case err := <-done:
		t.Fatalf("rollover exited before handler finished: %v", err)
	case <-ctx.Done():
		<-done
		t.Fatal("handler did not finish before timeout")
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		stop()
		<-done
		t.Fatal(err)
	}
	if err := <-done; err == nil || cmd.ProcessState.ExitCode() != 4 || ctx.Err() != nil {
		t.Fatalf("expected uncertain outcome after interrupt, got %v", err)
	}
}

func (p *rotationInterruption) observe(w http.ResponseWriter, r *http.Request, router http.Handler) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/key-change") {
		return
	}
	p.calls.Add(1)
	if pause := p.pause.Swap(nil); pause != nil {
		router.ServeHTTP(&discardFinalization{ResponseWriter: w}, r)
		close(pause.committed)
		select {
		case <-r.Context().Done():
		case <-pause.release:
		}
		panic(http.ErrAbortHandler)
	}
	if p.drop.CompareAndSwap(true, false) {
		router.ServeHTTP(&discardFinalization{ResponseWriter: w}, r)
		panic(http.ErrAbortHandler)
	}
}
