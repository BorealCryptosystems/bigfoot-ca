// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package ca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/checkpoint"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

// Interrupt real private HTTPS exchanges without substituting a signer.
type mirrorFaults struct {
	offline atomic.Bool
	drop    atomic.Bool
	calls   atomic.Int32
	hold    atomic.Bool
	signed  chan struct{}
	release chan struct{}
}

func (f *mirrorFaults) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.offline.Load() {
			panic(http.ErrAbortHandler)
		}
		if r.URL.Path != "/internal/mtc/mirror/public/refresh" {
			next.ServeHTTP(w, r)
			return
		}
		f.calls.Add(1)
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		if f.drop.Load() {
			panic(http.ErrAbortHandler)
		}
		if f.hold.CompareAndSwap(true, false) {
			close(f.signed)
			select {
			case <-f.release:
			case <-r.Context().Done():
				return
			}
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}

func TestMTCIdlePublicDistribution(t *testing.T) {
	for _, tc := range []struct{ driver, prefix string }{
		{"bbolt", ""}, {"bbolt", "/mtc"}, {"badgerv1", "/mtc"}, {"badgerv2", ""},
	} {
		t.Run(tc.driver+tc.prefix, func(t *testing.T) {
			t.Parallel()
			faults := &mirrorFaults{signed: make(chan struct{}), release: make(chan struct{})}
			runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
				cfg.DB.Type = tc.driver
				cfg.MTC.ViewStore.Type = tc.driver
				cfg.MTC.Lifecycle.StateStore.Type = tc.driver
				cfg.MTC.Lifecycle.AnchorStore.Type = tc.driver
			}, func(t *testing.T, ca *CA, err error, _ *config.Config, internal mtcOptions, _ []net.Listener) {
				if err != nil {
					t.Fatal(err)
				}
				exerciseIdlePublication(t, ca, internal, tc.prefix, faults, tc.driver == "bbolt" && tc.prefix == "")
			}, faults.wrap)
		})
	}
}

func idleSource(t *testing.T, ca *CA, prefix string) *transport.PublicDistribution {
	t.Helper()
	cfg := ca.mtc.options.Runtime
	trust := cfg.Trust
	public, err := transport.NewPublicDistribution(transport.PrivateDistribution{
		Journal: ca.mtc.runtime.Journal, View: ca.mtc.runtime.View, Mirror: cfg.Mirror.(transport.MirrorClient),
		CAID: trust.CAID, MirrorID: trust.MirrorID, LogNumber: trust.LogNumber,
		CAPublic: trust.CAPublic, MirrorPublic: trust.MirrorPublic,
		Limits: transport.DistributionLimits{MaxResponseBytes: 64 << 10, MaxConcurrent: 2, MaxActiveLandmarks: 8},
	}, 3*time.Second, prefix)
	if err != nil {
		t.Fatal(err)
	}
	public.LDPEnabled = true
	public.PromotionInterval = time.Second
	return public
}

func idleSubmit(t *testing.T, ca *CA, id byte) [32]byte {
	t.Helper()
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	request := [32]byte{id}
	_, err = ca.mtc.runtime.Issuer.Submit(request, &x509.Certificate{
		Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(20 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, spki)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func idleProofPolicy(trust certificate.Trust) certificate.GenericTrust {
	policy := certificate.GenericTrust{
		AuthorityID: "idle.test", PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Hour), MinimumValid: 2,
		Cosigners: []certificate.PolicyCosigner{
			{ID: trust.CAID, Public: trust.CAPublic, Algorithm: "ML-DSA-44", Required: true, Role: "ca"},
			{ID: trust.MirrorID, Public: trust.MirrorPublic, Algorithm: "ML-DSA-44", Required: true, Role: "mirror"},
		},
	}
	trust.MirrorID = nil
	trust.MirrorPublic = nil
	trust.DNSName = "127.0.0.1"
	trust.Purpose = x509.ExtKeyUsageServerAuth
	trust.Now = time.Now()
	policy.Certificate = trust
	return policy
}

func exerciseIdlePublication(t *testing.T, ca *CA, internal mtcOptions, prefix string, f *mirrorFaults, faults bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	public := idleSource(t, ca, prefix)
	if public.Promote(ctx) == nil || f.calls.Load() != 0 {
		t.Fatal("empty log was refreshed")
	}
	runtime := ca.mtc.runtime
	request := idleSubmit(t, ca, 1)
	if ok, err := runtime.Worker.Step(ctx); !ok || err != nil {
		t.Fatal("publish", err)
	}
	if ok, err := runtime.Landmark.Step(time.Now()); !ok || err != nil {
		t.Fatal("landmark", err)
	}
	head, err := runtime.Journal.Published()
	if err != nil || head.Size != 1 {
		t.Fatal("unexpected base", err)
	}
	trust := internal.Runtime.Trust
	policy := idleProofPolicy(trust)
	sourceFor := func(id [32]byte) certificate.GenericSource {
		der, err := runtime.Issuer.Complete(ctx, id, time.Now())
		if err != nil {
			t.Fatal("complete", err)
		}
		source, err := certificate.ParseGenericSource(der, policy)
		if err != nil {
			t.Fatal("source", err, policy.Validate())
		}
		return source
	}
	source := sourceFor(request)
	// Neither the local view nor the mirror may attest a different tree,
	// even if a real CA key has signed it.
	changed := head
	changed.Root[0] ^= 1
	refresh := runtime.View.(interface {
		RefreshLocalCheckpoint(context.Context, checkpoint.State) (cosign.Signature, error)
	})
	if _, err := refresh.RefreshLocalCheckpoint(ctx, changed); err == nil {
		t.Fatal("CA refreshed divergent tree")
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err := refresh.RefreshLocalCheckpoint(canceled, head); err == nil {
		t.Fatal("CA refreshed after cancellation")
	}
	caName, err := certificate.Name(trust.CAID)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cosign.NewSigner(caName, internal.Runtime.Signer)
	if err != nil {
		t.Fatal(err)
	}
	replica := internal.Runtime.Mirror.(caTestMirror).replica
	for _, attempt := range []struct {
		state checkpoint.State
		when  time.Time
	}{{changed, time.Now()}, {head, time.Now().Add(time.Hour)}} {
		sig, err := signer.Sign(attempt.state.Origin, uint64(attempt.when.Unix()), 0, attempt.state.Size, attempt.state.Root)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := replica.RefreshLocalCheckpoint(ctx, attempt.state, sig); err == nil {
			t.Fatal("mirror refreshed a divergent or future checkpoint")
		}
	}
	long := idleSource(t, ca, prefix)
	long.MaxCheckpointAge = 24 * time.Hour
	for i := 0; i < 3; i++ {
		if err := long.Promote(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatal("fresh signatures were replaced")
	}

	ca.mtc.publicDistribution = public
	ca.mtc.publicInterval = time.Second
	ca.mtc.options.MaxRetries = 1
	server := httptest.NewTLSServer(public.Handler())
	defer server.Close()
	get := func(resource string) (int, []byte) {
		t.Helper()
		response, err := server.Client().Get(server.URL + prefix + "/1/" + resource)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 64<<10+1))
		if closeErr := response.Body.Close(); err != nil || closeErr != nil || len(data) > 64<<10 {
			t.Fatal(err, closeErr)
		}
		return response.StatusCode, data
	}
	wait := func(resource string, status int) []byte {
		t.Helper()
		deadline := time.Now().Add(9 * time.Second)
		for {
			got, data := get(resource)
			if got == status {
				return data
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: got %d, want %d", resource, got, status)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	verify := func(data []byte, source certificate.GenericSource) [2]uint64 {
		t.Helper()
		parsed, err := ldp.ParseResponse(data, ldp.Limits{
			MaxResponseBytes:   64 << 10,
			MaxCheckpointBytes: 64 << 10,
			MaxLandmarkBytes:   64 << 10,
			MaxProofs:          8,
			MaxHashesPerProof:  96,
			MaxSignatures:      2,
		})
		if err != nil || len(parsed.Checkpoint.Signatures) != 2 || parsed.Checkpoint.Size != head.Size || parsed.Checkpoint.Root != head.Root {
			t.Fatal("unexpected LDP checkpoint", err)
		}
		for _, age := range []time.Duration{3 * time.Second, 24 * time.Hour} {
			if _, err := ldp.AuthenticateResponse(parsed, source, policy, time.Now(), ldp.Freshness{MaxAge: age}, 64<<10, 256); err != nil {
				t.Fatal("authenticate", err)
			}
		}
		return [2]uint64{parsed.Checkpoint.Signatures[0].Timestamp, parsed.Checkpoint.Signatures[1].Timestamp}
	}
	result := make(chan error, 1)
	go func() { result <- ca.mtc.run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-result:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("MTC supervisor leaked")
		}
	}()
	const path = "ldp?st=0&ed=1"
	first := verify(wait(path, 200), source)
	last := first
	// Exercise more than two complete age windows, without another issuance.
	until := time.Now().Add(7 * time.Second)
	for time.Now().Before(until) {
		time.Sleep(200 * time.Millisecond)
		status, data := get(path)
		if status != 200 {
			t.Fatalf("idle LDP returned %d", status)
		}
		next := verify(data, source)
		if next[0] < last[0] || next[1] < last[1] {
			t.Fatal("signature regressed")
		}
		last = next
	}
	if last[0] <= first[0]+3 || last[1] <= first[1]+3 {
		t.Fatalf("timestamps did not advance %v -> %v", first, last)
	}
	t.Logf("unchanged head %d, signatures %v -> %v", head.Size, first, last)
	if !faults {
		return
	}
	// No refresh at this point may alter either stored issuance signature.
	persisted, err := runtime.Issuer.Complete(ctx, request, time.Now())
	if err != nil || !bytes.Equal(source.Leaf.Raw, persisted) {
		t.Fatal("idle refresh changed the standalone certificate", err)
	}
	f.drop.Store(true)
	wait(path, 503)
	wait("checkpoint", 503)
	f.drop.Store(false)
	recovered := verify(wait(path, 200), source)
	f.offline.Store(true)
	if status, data := get(path); status != 200 || verify(data, source) != recovered {
		t.Fatal("lost fresh proof on outage")
	}
	wait(path, 503)
	f.offline.Store(false)
	verify(wait(path, 200), source)
	// The next real response is held while the journal advances.
	f.hold.Store(true)
	select {
	case <-f.signed:
	case <-time.After(5 * time.Second):
		t.Fatal("no refresh started")
	}
	_, before := get("checkpoint")
	second := idleSubmit(t, ca, 2)
	close(f.release)
	deadline := time.Now().Add(9 * time.Second)
	for {
		state, err := runtime.Journal.Published()
		if err != nil {
			t.Fatal(err)
		}
		if state.Size == 2 {
			head = state
			break
		}
		if status, after := get("checkpoint"); status == 200 && !bytes.Equal(before, after) {
			// A delayed signature made before the successor was observed is
			// still valid for its immutable published prefix. An append alone
			// must not invalidate it or fabricate a newer signed tree.
			signed, signature, err := cosign.ParseCheckpointNote(after, head.Origin, caName, trust.CAPublic)
			if err != nil || signed.Size < head.Size || signature.Timestamp == 0 {
				t.Fatal("delayed response regressed or lost authentication")
			}
			publishedNow, err := runtime.Journal.Published()
			if err != nil || signed.Size > publishedNow.Size {
				t.Fatal("delayed response exposed an unpublished tree")
			}
			root, err := runtime.Journal.RootAt(signed.Size)
			if err != nil || root != signed.Root {
				t.Fatal("delayed response changed the published prefix")
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("new publication timed out")
		}
		time.Sleep(25 * time.Millisecond)
	}
	data := wait("ldp?st=1&ed=2", 200)
	secondSource := sourceFor(second)
	if secondSource.Interval.Start != 1 {
		t.Fatal("nonzero subtree not exercised")
	}
	verify(data, secondSource)
	mirror, err := transport.NewPublicMirrorDistribution(internal.Runtime.Mirror.(caTestMirror).replica, 64<<10, 2, 3*time.Second, prefix)
	if err != nil {
		t.Fatal(err)
	}
	// Both public views must converge on the exact same signed note.
	for {
		if err := mirror.Promote(ctx); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		resource := fmt.Sprintf("%s/%x/checkpoint", prefix, sha256.Sum256([]byte(head.Origin)))
		mirror.Handler().ServeHTTP(rec, httptest.NewRequest("GET", resource, nil))
		status, note := get("checkpoint")
		if status == 200 && rec.Code == 200 && bytes.Equal(note, rec.Body.Bytes()) {
			break
		}
		if time.Now().After(deadline.Add(4 * time.Second)) {
			t.Fatal("public mirror did not converge")
		}
		time.Sleep(30 * time.Millisecond)
	}
}
