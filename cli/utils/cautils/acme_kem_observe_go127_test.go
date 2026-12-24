// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package cautils

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/smallstep/nosql"
)

func TestACMEKEMReadOnlyBinary(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires BIGFOOT_CLI_BIN")
	}
	testKEMLifecycleServer(t, binary, &kemInterruption{})
}

// Interrupt the real HTTPS flow, without manufacturing a response or an
// order state. The signed case commits the exact DER before losing the
// acknowledgement. No test code signs or publishes a certificate.
type kemInterruption struct {
	*acmeNoSQL.DB
	beforeAuth, beforeFinalize, afterSignature                atomic.Bool
	dropRead                                                  atomic.Bool
	cancelRead                                                atomic.Pointer[context.CancelFunc]
	signed, ordersRead, certificateReads, otherRead, requests atomic.Int64
}

func (g *kemInterruption) StageSignedPoPOrder(ctx context.Context, account, provisioner, order, token string, chain []*x509.Certificate) error {
	if err := g.DB.StageSignedPoPOrder(ctx, account, provisioner, order, token, chain); err != nil {
		return err
	}
	g.signed.Add(1)
	if g.afterSignature.CompareAndSwap(true, false) {
		return errors.New("interrupted after durable certificate signature")
	}
	return nil
}

func (g *kemInterruption) inspect(r *http.Request, reading bool) {
	g.requests.Add(1)
	if r.Method != http.MethodPost {
		return
	}
	if !reading {
		if strings.Contains(r.URL.Path, "/authz/") && g.beforeAuth.CompareAndSwap(true, false) ||
			strings.HasSuffix(r.URL.Path, "/finalize") && g.beforeFinalize.CompareAndSwap(true, false) {
			panic(http.ErrAbortHandler)
		}
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(data))
	var signed struct {
		Payload *string `json:"payload"`
	}
	switch {
	case err != nil || json.Unmarshal(data, &signed) != nil || signed.Payload == nil || *signed.Payload != "":
		g.otherRead.Add(1)
	case strings.HasPrefix(r.URL.Path, "/acme/pop-acme/order/"):
		g.ordersRead.Add(1)
		if cancel := g.cancelRead.Swap(nil); cancel != nil {
			(*cancel)()
			panic(http.ErrAbortHandler)
		}
		if g.dropRead.Load() {
			panic(http.ErrAbortHandler)
		}
	case strings.HasPrefix(r.URL.Path, "/acme/pop-acme/certificate/"):
		g.certificateReads.Add(1)
	default:
		g.otherRead.Add(1)
	}
}

type kemObservationFixture struct {
	binary, dir, webroot, directory, account, accountPassword, tlsRoot string
	trusted                                                            []string
	store                                                              nosql.DB
	gate                                                               *kemInterruption
	reading                                                            *atomic.Bool
	unexpected                                                         *atomic.Int64
}

func (f *kemObservationFixture) interrupt(t *testing.T, label string, point *atomic.Bool, status acme.Status) (string, *acme.Order) {
	t.Helper()
	cert := filepath.Join(f.dir, label+".crt")
	point.Store(true)
	args := append([]string{"ca", "certificate"}, f.trusted...)
	args = append(args, "--kty", string(mlkem.MLKEM768), "--provisioner", "pop-acme", "--webroot", f.webroot, "127.0.0.1", cert, cert+".key")
	out, err := exec.CommandContext(t.Context(), f.binary, args...).CombinedOutput()
	if err == nil || point.Load() {
		t.Fatalf("did not interrupt %s at requested boundary", label)
	}
	if _, err := os.Lstat(cert); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("interruption installed a certificate")
	}
	ref, err := readOrderReference(cert + ".order")
	if err != nil {
		t.Fatal(err)
	}
	stage := "ready, finalization not confirmed"
	if status == acme.StatusPending {
		stage = "order created, authorization not confirmed"
	}
	if !bytes.Contains(out, []byte("issuance outcome unknown")) || !bytes.Contains(out, []byte(stage)) ||
		!bytes.Contains(out, []byte(cert+".order")) || bytes.Contains(out, []byte(ref)) {
		t.Fatal("unsafe or incomplete interrupted order diagnostic")
	}
	order, err := f.gate.GetOrder(t.Context(), path.Base(ref))
	if err != nil || order.Status != status || order.CertificateID != "" {
		t.Fatalf("interrupted %s has wrong order state: %v", label, err)
	}
	return cert, order
}

func (f *kemObservationFixture) observe(t *testing.T, cert string, status acme.Status, problem string) {
	t.Helper()
	ref, err := readOrderReference(cert + ".order")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(ref))
	reference := hex.EncodeToString(digest[:])
	snapshot := func(name string) [32]byte {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(data)
		return sha256.Sum256(data)
	}
	account, key, orderFile := snapshot(f.account), snapshot(cert+".key"), snapshot(cert+".order")
	for _, structured := range []bool{false, true} {
		args := append([]string{"ca", "certificate"}, f.trusted...)
		if structured {
			args = append(args, "--order-json")
		}
		args = append(args, "--retrieve-order", "--order-file", cert+".order", "--kty", string(mlkem.MLKEM768), "--provisioner", "pop-acme", "127.0.0.1", cert, cert+".key")
		before := f.gate.ordersRead.Load()
		certReads := f.gate.certificateReads.Load()
		signed := f.gate.signed.Load()
		cmd := exec.CommandContext(t.Context(), f.binary, args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		f.reading.Store(true)
		raw, err := cmd.Output()
		f.reading.Store(false)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() <= 0 {
			t.Fatal("incomplete recovery did not return a nonzero status")
		}
		if f.unexpected.Load() != 0 || f.gate.otherRead.Load() != 0 || f.gate.ordersRead.Load() != before+1 || f.gate.certificateReads.Load() != certReads || f.gate.signed.Load() != signed {
			t.Fatalf("observation sent unexpected requests: %d other endpoints, %d unexpected POSTs, %d order reads", f.unexpected.Load(), f.gate.otherRead.Load(), f.gate.ordersRead.Load()-before)
		}
		if bytes.Contains(raw, []byte(ref)) || strings.Contains(stderr.String(), ref) {
			t.Fatal("protected order URL disclosed")
		}
		if structured {
			var out map[string]string
			if json.Unmarshal(raw, &out) != nil || out["status"] != string(status) || out["effect"] != "unknown" ||
				out["problem"] != problem || out["reference"] != reference {
				t.Fatalf("unexpected JSON observation for %s (expected error %s), length %d", status, problem, len(raw))
			}
			if _, ok := out["status"]; ok && status == "" {
				t.Fatal("invented status after denied access")
			}
		} else {
			want := "Order reference " + reference + "\n"
			if status != "" {
				want += "ACME " + string(status) + "\n"
			}
			if problem != "" {
				want += "ACME error " + problem + "\n"
			}
			want += "Issuance outcome unknown\n"
			if string(raw) != want {
				t.Fatalf("unexpected human observation for %s (expected error %s), length %d", status, problem, len(raw))
			}
		}
		if _, err := os.Lstat(cert); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("observation wrote an unverified certificate")
		}
		if snapshot(f.account) != account || snapshot(cert+".key") != key || snapshot(cert+".order") != orderFile {
			t.Fatal("observation modified local credentials or order reference")
		}
		t.Logf("observation status=%q problem=%q json=%t, effect unknown, one POST-as-GET and zero issuance calls", status, problem, structured)
	}
}

func (f *kemObservationFixture) exercise(t *testing.T) {
	gate := f.gate
	cert, pending := f.interrupt(t, "pending", &gate.beforeAuth, acme.StatusPending)
	f.observe(t, cert, acme.StatusPending, "")
	t.Run("transport-lost", func(t *testing.T) {
		f.gate.dropRead.Store(true)
		defer f.gate.dropRead.Store(false)
		f.observe(t, cert, "", "")
	})
	t.Run("wrong-resource", func(t *testing.T) { f.foreignReferences(t, cert) })
	t.Run("canceled-read", func(t *testing.T) {
		password, err := kemAccountPassword(f.accountPassword, false)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(password[:cap(password)])
		account, err := readKEMAccountCredential(f.account, f.directory, password)
		if err != nil {
			t.Fatal(err)
		}
		reader, err := ca.NewKEMOrderReader(t.Context(), f.directory, account.AccountURL, account.Key, ca.WithRootFile(f.tlsRoot))
		if err != nil {
			t.Fatal(err)
		}
		ref, err := readOrderReference(cert + ".order")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		f.reading.Store(true)
		defer f.reading.Store(false)
		before := gate.ordersRead.Load()
		gate.cancelRead.Store(&cancel)
		order, chain, err := reader.Observe(ctx, ref)
		if !errors.Is(err, context.Canceled) || order != nil || chain != nil || gate.ordersRead.Load() != before+1 || gate.otherRead.Load() != 0 {
			t.Fatal("canceled POST-as-GET returned data, lost cancellation or issued another request")
		}
	})
	client, err := OpenKEMACMEAccount(f.directory, f.account, f.accountPassword, ca.WithRootFile(f.tlsRoot))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := readOrderReference(cert + ".order")
	if err != nil {
		t.Fatal(err)
	}
	source, err := client.GetOrder(ref)
	if err != nil {
		t.Fatal(err)
	}
	rejected := false
	for _, link := range source.AuthorizationURLs {
		az, err := client.GetAuthz(link)
		if err != nil {
			t.Fatal(err)
		}
		if az.Identifier.Type != acme.PoP {
			continue
		}
		wrong, err := json.Marshal(map[string]string{"proof": base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
		if err != nil {
			t.Fatal(err)
		}
		if err := client.ValidateWithPayload(az.Challenges[0].URL, wrong); err != nil {
			t.Fatal(err)
		}
		rejected = true
	}
	if _, err := f.store.Get([]byte("acme_pop_trace"), []byte(pending.ID)); !nosql.IsErrNotFound(err) || gate.signed.Load() != 0 || !rejected {
		t.Fatal("badPoP did not precede the issuance boundary")
	}
	f.observe(t, cert, acme.StatusInvalid, "badPoP")
	readyCert, _ := f.interrupt(t, "ready", &gate.beforeFinalize, acme.StatusReady)
	f.observe(t, readyCert, acme.StatusReady, "")
	signedCert, signed := f.interrupt(t, "signed", &gate.afterSignature, acme.StatusProcessing)
	if der, err := f.store.Get([]byte("acme_pop_trace_der"), []byte(signed.ID)); err != nil || len(der) == 0 || gate.signed.Load() != 1 {
		t.Fatal("signed interruption did not retain the exact DER")
	}
	f.observe(t, signedCert, acme.StatusProcessing, "")
	t.Run("processing-read-bound", func(t *testing.T) {
		// Keep the real signed order in processing. Only signed reads may
		// repeat while the operator has not reconciled the interruption.
		ref, err := readOrderReference(signedCert + ".order")
		if err != nil {
			t.Fatal(err)
		}
		current, err := client.GetOrder(ref)
		if err != nil || current.Status != acme.StatusProcessing {
			t.Fatal("missing processing order")
		}
		current.ID = ref
		f.reading.Store(true)
		defer f.reading.Store(false)
		before := gate.ordersRead.Load()
		if result, err := waitKEMOrder(t.Context(), client, current, acme.StatusValid); !errors.Is(err, errKEMOrderStillProcessing) || result != nil ||
			gate.ordersRead.Load()-before != kemOrderReads || gate.signed.Load() != 1 ||
			gate.otherRead.Load() != 0 || f.unexpected.Load() != 0 {
			t.Fatal("processing observation repeated a mutation or did not respect the read bound")
		}
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		before = gate.ordersRead.Load()
		if result, err := waitKEMOrder(cancelled, client, current, acme.StatusValid); result != nil ||
			!errors.Is(err, context.Canceled) || gate.ordersRead.Load() != before {
			t.Fatal("canceled KEM observation issued another request")
		}
	})
	for _, id := range signed.AuthorizationIDs {
		az, err := gate.GetAuthorization(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if az.Identifier.Type != acme.PoP {
			continue
		}
		az.Status = acme.StatusDeactivated
		if err := gate.UpdateAuthorization(t.Context(), az); err != nil {
			t.Fatal(err)
		}
	}
	f.observe(t, signedCert, acme.StatusInvalid, "orderNotReady")
	t.Run("chain-and-output", func(t *testing.T) {
		f.verifiedResult(t)
		f.recoverReplacements(t)
	})
	account, err := gate.GetAccount(t.Context(), pending.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	account.Status = acme.StatusDeactivated
	if err := gate.UpdateAccount(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	f.observe(t, signedCert, "", "")
}

func (f *kemObservationFixture) foreignReferences(t *testing.T, cert string) {
	prefix := strings.TrimSuffix(f.directory, "/directory")
	foreign := filepath.Join(f.dir, "foreign.order")
	for _, ref := range []string{prefix + "/new-order", prefix + "/order/id/finalize", prefix + "/revoke-cert", prefix + "/order/id?x", prefix + "/order/a%2fb", strings.TrimSuffix(prefix, "/pop-acme") + "/other/order/x"} {
		if err := os.WriteFile(foreign, []byte(ref), 0600); err != nil {
			t.Fatal(err)
		}
		before := f.gate.requests.Load()
		args := append([]string{"ca", "certificate"}, f.trusted...)
		args = append(args, "--retrieve-order", "--order-file", foreign, "--kty", string(mlkem.MLKEM768), "--provisioner", "pop-acme", "127.0.0.1", cert, cert+".key")
		out, err := exec.CommandContext(t.Context(), f.binary, args...).CombinedOutput()
		if err == nil || bytes.Contains(out, []byte(ref)) || f.gate.requests.Load() != before {
			t.Fatal("unapproved reference disclosed, accepted or sent to the network")
		}
	}
}

func (f *kemObservationFixture) verifiedResult(t *testing.T) {
	cert := filepath.Join(f.dir, "original.crt")
	output := cert + ".read"
	args := append([]string{"ca", "certificate"}, f.trusted...)
	args = append(args, "--kty", string(mlkem.MLKEM768), "--provisioner", "pop-acme", "--webroot", f.webroot, "127.0.0.1", cert, cert+".key")
	if err := exec.CommandContext(t.Context(), f.binary, args...).Run(); err != nil {
		t.Fatalf("issue reference order: %v", err)
	}
	f.reading.Store(true)
	defer f.reading.Store(false)
	for _, trusted := range []bool{false, true, true} {
		args = append([]string{"ca", "certificate"}, f.trusted...)
		if !trusted {
			for i, opt := range args {
				if opt == "--ca-root" {
					args[i+1] = f.tlsRoot
				}
			}
		}
		args = append(args, "--retrieve-order", "--order-file", cert+".order", "--order-json", "--kty", string(mlkem.MLKEM768), "--provisioner", "pop-acme", "127.0.0.1", output, cert+".key")
		before, reads, signed := f.gate.ordersRead.Load(), f.gate.certificateReads.Load(), f.gate.signed.Load()
		raw, err := exec.CommandContext(t.Context(), f.binary, args...).Output()
		if f.unexpected.Load() != 0 || f.gate.otherRead.Load() != 0 || f.gate.ordersRead.Load() != before+1 || f.gate.certificateReads.Load() != reads+1 || f.gate.signed.Load() != signed {
			t.Fatal("unexpected operation during certificate recovery")
		}
		var report map[string]string
		if json.Unmarshal(raw, &report) != nil || report["status"] != "valid" {
			t.Fatal("missing authenticated order state")
		}
		if !trusted {
			if err == nil || report["effect"] != "unknown" {
				t.Fatal("untrusted chain accepted")
			}
			if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("untrusted chain installed")
			}
			continue
		}
		if err != nil || report["effect"] != "issued" {
			t.Fatal("trusted result not recovered")
		}
		got, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(cert)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("recovered file differs from original issuance")
		}
	}
}

func (f *kemObservationFixture) recoverReplacements(t *testing.T) {
	t.Helper()
	initial := filepath.Join(f.dir, "original.crt")
	renewed, changed := initial+".renewed", initial+".changed"
	key := initial + ".key"
	run := func(want bool, verb []string, args ...string) {
		t.Helper()
		cmd := append([]string{"ca"}, verb...)
		cmd = append(cmd, f.trusted...)
		cmd = append(cmd, args...)
		err := exec.CommandContext(t.Context(), f.binary, cmd...).Run()
		if (err == nil) != want {
			t.Fatalf("%s unexpected replacement result: %v", verb[0], err)
		}
	}
	run(true, []string{"renew"}, "--webroot", f.webroot, "--out", renewed, initial, key)
	run(true, []string{"rekey"}, "--webroot", f.webroot, "--out-cert", changed, "--out-key", changed+".key", renewed, key)
	f.reading.Store(true)
	defer f.reading.Store(false)
	signed := f.gate.signed.Load()
	for _, tc := range []struct{ cert, prior, key string }{
		{renewed, initial, key}, {changed, renewed, changed + ".key"},
	} {
		want, err := os.ReadFile(tc.cert)
		if err != nil {
			t.Fatal(err)
		}
		for _, verb := range [][]string{{"certificate", "--retrieve-order"}, {"acme", "order", "retrieve"}} {
			dst := tc.cert + ".copy-" + verb[0]
			for _, predecessor := range []string{"", tc.cert, tc.prior} {
				args := []string{"--order-file", tc.cert + ".order", "--provisioner", "pop-acme", "--kty", string(mlkem.MLKEM768)}
				if predecessor != "" {
					args = append(args, "--previous-certificate", predecessor)
				}
				ok := predecessor == tc.prior
				run(ok, verb, append(args, "127.0.0.1", dst, tc.key)...)
				if f.unexpected.Load() != 0 || f.gate.otherRead.Load() != 0 || f.gate.signed.Load() != signed {
					t.Fatal("KEM replacement recovery attempted a new effect")
				}
				got, err := os.ReadFile(dst)
				if ok && (err != nil || !bytes.Equal(want, got)) || !ok && !os.IsNotExist(err) {
					t.Fatal("incorrect KEM replacement installation")
				}
			}
		}
	}
}
