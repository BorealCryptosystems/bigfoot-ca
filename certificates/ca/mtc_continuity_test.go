// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ledger"
)

const publicTestCRLPath = "/status/direct.crl"

func testMTCPublicConfig(t *testing.T, lifetime time.Duration) (*x509.Certificate, func(*config.Config)) {
	t.Helper()
	root, key := mtcTestRoot(t)
	identity := mtcTestTLSIdentity(t, root, key, 2, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	identity.Leaf.DNSNames = []string{"ca.example.test"}
	der, err := x509.CreateCertificate(rand.Reader, identity.Leaf, root, identity.Leaf.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	identity.Certificate[0] = der
	identity.Leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writeMTCIdentity(t, t.TempDir(), "public", identity)
	duration := func(d time.Duration) *provisioner.Duration {
		return &provisioner.Duration{Duration: d}
	}
	configure := func(c *config.Config) {
		c.CRL = &config.CRLConfig{
			Enabled:       true,
			CacheDuration: duration(lifetime),
			RenewPeriod:   duration(time.Second),
		}
		c.MTC.Public = &config.MTCPublicDistributionConfig{
			PrefixURL:          "https://ca.example.test/mtc",
			CRLURL:             "https://ca.example.test" + publicTestCRLPath,
			Address:            "127.0.0.1:0",
			ServerName:         "ca.example.test",
			ServerCert:         certFile,
			ServerKey:          keyFile,
			MaxResponseBytes:   64 << 10,
			MaxConcurrent:      2,
			MaxActiveLandmarks: 256,
			MaxCheckpointAge:   duration(time.Hour),
			PromotionInterval:  duration(time.Second),
			ReadHeaderTimeout:  duration(time.Second),
			ReadTimeout:        duration(2 * time.Second),
			WriteTimeout:       duration(2 * time.Second),
			IdleTimeout:        duration(2 * time.Second),
		}
	}
	return root, configure
}

// Exercise the configured public handler over TLS, independently of log
// publication. No leaf, checkpoint or landmark exists during this test.
func TestMTCPublicCRLExpiryAndSupervisedRecovery(t *testing.T) {
	const path = publicTestCRLPath
	const lifetime = 4 * time.Second
	root, configure := testMTCPublicConfig(t, lifetime)
	runConfiguredMTCServiceCase(t, nil, configure, func(t *testing.T, ca *CA, err error,
		_ *config.Config, _ mtcOptions, _ []net.Listener,
	) {
		if err != nil {
			t.Fatal(err)
		}
		issuer, err := x509.ParseCertificate(ca.mtc.options.CACertificateDER)
		if err != nil {
			t.Fatal(err)
		}
		public := httptest.NewUnstartedServer(ca.mtcPublicSrv.Handler)
		public.TLS = ca.mtcPublicSrv.TLSConfig.Clone()
		public.StartTLS()
		defer public.Close()
		roots := x509.NewCertPool()
		roots.AddCert(root)
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				ServerName: "ca.example.test",
				MinVersion: tls.VersionTLS13,
			}},
		}
		defer client.CloseIdleConnections()
		read := func(resource string, want int) []byte {
			t.Helper()
			resp, err := client.Get(public.URL + resource)
			if err != nil {
				t.Fatal(err)
			}
			wire, readErr := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
			if closeErr := resp.Body.Close(); readErr != nil || closeErr != nil || len(wire) > 64<<10 || resp.StatusCode != want {
				t.Fatalf("GET %s = %d (want %d), size=%d, read=%v close=%v", resource, resp.StatusCode, want, len(wire), readErr, closeErr)
			}
			if want == http.StatusOK && (resp.Header.Get("Content-Type") != "application/pkix-crl" || resp.Header.Get("Cache-Control") != "no-cache") {
				t.Fatal("missing public CRL headers")
			}
			if want == http.StatusServiceUnavailable && resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("cacheable stale response")
			}
			return wire
		}
		verify := func() *x509.RevocationList {
			t.Helper()
			wire := read(path, http.StatusOK)
			list, err := x509.ParseRevocationList(wire)
			if err != nil || list.Number == nil || !list.Number.IsInt64() || list.CheckSignatureFrom(issuer) != nil ||
				list.NextUpdate.Sub(list.ThisUpdate) != lifetime || !time.Now().Before(list.NextUpdate) ||
				list.ThisUpdate.After(time.Now()) || len(list.RevokedCertificateEntries) != 0 {
				t.Fatalf("invalid direct CRL: %v", err)
			}
			t.Logf("CRL %s, thisUpdate=%s nextUpdate=%s", list.Number, list.ThisUpdate, list.NextUpdate)
			return list
		}
		initial := verify()
		if initial.Number.Sign() != 0 {
			t.Fatal("first CRL is not number zero")
		}
		read(path+"?next=1", http.StatusNotFound)
		read("/mtc/1/checkpoint", http.StatusServiceUnavailable)
		// The supervisor has not started. Let the signed deadline pass and
		// check that a read cannot generate, or serve, a replacement.
		time.Sleep(time.Until(initial.NextUpdate))
		if bytes.Contains(read(path, http.StatusServiceUnavailable), initial.Raw) {
			t.Fatal("expired CRL leaked")
		}
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() { result <- ca.mtc.run(ctx) }()
		defer func() {
			cancel()
			if err := <-result; err != nil {
				t.Errorf("shutdown: %v", err)
			}
		}()
		previous := initial
		for range 2 {
			// Allow multiple renewal ticks under race instrumentation.
			deadline := time.Now().Add(5 * ca.mtc.crlInterval)
			for {
				current, err := ca.auth.GetCertificateRevocationList()
				if err == nil && current.Number > previous.Number.Int64() {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("no renewal after CRL %s: %v", previous.Number, err)
				}
				time.Sleep(25 * time.Millisecond)
			}
			next := verify()
			if next.Number.Cmp(previous.Number) <= 0 || !next.NextUpdate.After(previous.NextUpdate) {
				t.Fatal("renewal failed to advance the signed number and deadline")
			}
			previous = next
		}
		read("/mtc/1/checkpoint", http.StatusServiceUnavailable)
	})
}

func TestMTCServiceTLSGeneratedDeadline(t *testing.T) {
	runConfiguredMTCServiceCase(t, nil, func(c *config.Config) {
		c.MTC.ServiceTLSUntilIssuerExpiry = true
	}, func(t *testing.T, ca *CA, err error, _ *config.Config, _ mtcOptions, _ []net.Listener) {
		if err != nil {
			t.Fatal(err)
		}
		cert, err := ca.auth.GetTLSCertificate()
		if err != nil {
			t.Fatal(err)
		}
		issuer := ca.auth.GetIntermediateCertificate()
		if issuer == nil || cert.Leaf == nil || cert.Leaf.CheckSignatureFrom(issuer) != nil ||
			!cert.Leaf.NotAfter.Equal(issuer.NotAfter) {
			t.Fatal("unexpected service TLS issuer or expiry")
		}
		t.Logf("generated service TLS expires with HTTPS issuer at %s", issuer.NotAfter)
	})
}

// Reopen the existing authority after both signatures expire. A GET may
// observe a newly promoted proof, but cannot initiate a private exchange.
func TestMTCLDPColdRestart(t *testing.T) {
	_, public := testMTCPublicConfig(t, 5*time.Minute)
	faults := &mirrorFaults{}
	const maxAge = 3 * time.Second
	configure := func(cfg *config.Config) {
		public(cfg)
		cfg.MTC.Lifecycle = nil
		cfg.MTC.Public.MaxCheckpointAge = &provisioner.Duration{Duration: maxAge}
		cfg.MTC.Public.WriteTimeout = &provisioner.Duration{Duration: time.Second}
		cfg.MTC.Public.LDPCheckpointInterval = &provisioner.Duration{Duration: 24 * time.Hour}
		cfg.MTC.LDP = &config.MTCLDPConfig{
			ExperimentalOID:   "1.3.6.1.4.1.68084.1.2.2.1.1",
			MaxExtensionBytes: 512,
		}
	}
	runConfiguredMTCServiceCase(t, nil, configure, func(t *testing.T, ca *CA, err error,
		cfg *config.Config, internal mtcOptions, _ []net.Listener,
	) {
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		request := idleSubmit(t, ca, 1)
		runtime := ca.mtc.runtime
		if ok, err := runtime.Worker.Step(ctx); err != nil || !ok {
			t.Fatalf("checkpoint %t: %v", ok, err)
		}
		if ok, err := runtime.Landmark.Step(time.Now()); err != nil || !ok {
			t.Fatalf("landmark %t: %v", ok, err)
		}
		standalone, err := runtime.Issuer.Complete(ctx, request, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := ca.mtc.publicDistribution.Promote(ctx); err != nil {
			t.Fatal(err)
		}
		policy := idleProofPolicy(internal.Runtime.Trust)
		source, err := certificate.ParseGenericSource(standalone, policy)
		if err != nil {
			t.Fatal(err)
		}
		issuer, err := x509.ParseCertificate(ca.mtc.options.CACertificateDER)
		if err != nil {
			t.Fatal(err)
		}
		const path = "/mtc/1/ldp?st=0&ed=1"
		read := func(c *CA, resource string) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			c.mtcPublicSrv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, resource, nil))
			return rec
		}
		checkpoint := func(rec *httptest.ResponseRecorder) ldp.Checkpoint {
			t.Helper()
			body, err := ldp.ParseResponse(rec.Body.Bytes(), ldp.Limits{
				MaxResponseBytes:   64 << 10,
				MaxCheckpointBytes: 64 << 10,
				MaxLandmarkBytes:   64 << 10,
				MaxProofs:          8,
				MaxHashesPerProof:  96,
				MaxSignatures:      2,
			})
			if err != nil || rec.Code != http.StatusOK || len(body.Checkpoint.Signatures) != 2 {
				t.Fatalf("LDP response %d: %v", rec.Code, err)
			}
			if _, err := ldp.AuthenticateResponse(body, source, policy, time.Now(), ldp.Freshness{MaxAge: maxAge}, 64<<10, 256); err != nil {
				t.Fatal("withdrawn or invalid proof after promotion", err)
			}
			return body.Checkpoint
		}
		const pathV3 = "/mtc/1/ldp?v=3&st=0&ed=1"
		v3 := func(c *CA, head *ldp.LocalHead) ldp.ResponseV3 {
			t.Helper()
			rec := read(c, pathV3)
			body, err := ldp.ParseResponseV3(rec.Body.Bytes(), ldp.Limits{
				MaxResponseBytes: 64 << 10, MaxCheckpointBytes: 64 << 10, MaxLandmarkBytes: 64 << 10,
				MaxProofs: 3, MaxHashesPerProof: 96, MaxSignatures: 2,
			})
			if err != nil || rec.Code != http.StatusOK || len(body.Checkpoint.Signatures) != 2 {
				t.Fatalf("v3 response %d: %v", rec.Code, err)
			}
			if _, err = ldp.AuthenticateResponseV3(body, source, policy, head, time.Now(), ldp.Freshness{MaxAge: maxAge}, 64<<10, 256); err != nil {
				t.Fatal("invalid v3 checkpoint", err)
			}
			store, err := ledger.OpenLDPStore(c.mtc.runtime.Journal)
			if err != nil {
				t.Fatal(err)
			}
			s, token, err := store.LDPSelection(ctx)
			if err != nil || len(token) == 0 || len(s.Positions) != 1 || s.Positions[0] != body.Checkpoint.Size {
				t.Fatal("missing or duplicate v3 position", err)
			}
			return body
		}
		first := checkpoint(read(ca, path))
		beforeV3 := v3(ca, nil)
		if beforeV3.Checkpoint.Size != first.Size || beforeV3.Checkpoint.Root != first.Root {
			t.Fatal("inconsistent initial checkpoints")
		}
		originalTLS := ca.acmeSrv.TLSConfig.Clone()
		if err := ca.Stop(); err != nil {
			t.Fatal(err)
		}
		latest := max(first.Signatures[0].Timestamp, first.Signatures[1].Timestamp)
		time.Sleep(time.Until(time.Unix(int64(latest), 0).Add(maxAge)))
		// No initialization option is used when reopening the 0.4.0 stores.
		reopened, err := New(cfg, WithTLSConfig(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: originalTLS.Certificates,
		}))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := reopened.Stop(); err != nil {
				t.Error(err)
			}
		}()
		faults.offline.Store(true)
		before := faults.calls.Load()
		if rec := read(reopened, pathV3); rec.Code != http.StatusServiceUnavailable || faults.calls.Load() != before {
			t.Fatal("unsupervised v3 GET served an expired envelope or contacted the mirror")
		}
		if rec := read(reopened, path); rec.Code != http.StatusServiceUnavailable || faults.calls.Load() != before {
			t.Fatal("unsupervised GET served a stale proof or attempted a refresh")
		}
		result := make(chan error, 1)
		runCtx, cancel := context.WithCancel(ctx)
		go func() { result <- reopened.mtc.run(runCtx) }()
		defer func() {
			cancel()
			if err := <-result; err != nil {
				t.Error(err)
			}
		}()
		deadline := time.Now().Add(8 * time.Second)
		// The unavailable mirror prevents issuance startup. Historical
		// reads and the independent proof/CRL services remain available.
		for reopened.MTCServiceError() == nil {
			if time.Now().After(deadline) {
				t.Fatal("mirror startup failure was not observed")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if reopened.mtc.gate.available() || !reopened.mtc.gate.readable() {
			t.Fatal("mirror outage did not preserve read-only availability")
		}
		// Keep the mirror unavailable for a full poll. An expired publication
		// cannot preclude serving the independently signed CRL on its own path.
		time.Sleep(reopened.mtc.publicInterval)
		if rec := read(reopened, path); rec.Code != http.StatusServiceUnavailable {
			t.Fatal("expired proof served during outage")
		}
		if rec := read(reopened, pathV3); rec.Code != http.StatusServiceUnavailable {
			t.Fatal("expired v3 proof served during outage")
		}
		saved, found, err := reopened.mtc.runtime.Issuer.StoredACMECertificate(request)
		if err != nil || !found || !bytes.Equal(saved, standalone) {
			t.Fatal("historical certificate unavailable during mirror outage", err)
		}
		crl := read(reopened, publicTestCRLPath)
		parsed, err := x509.ParseRevocationList(crl.Body.Bytes())
		if err != nil || crl.Code != http.StatusOK || parsed.CheckSignatureFrom(issuer) != nil ||
			parsed.ThisUpdate.After(time.Now()) || !time.Now().Before(parsed.NextUpdate) {
			t.Fatalf("independent CRL: %d %v", crl.Code, err)
		}
		faults.offline.Store(false)
		deadline = time.Now().Add(8 * time.Second)
		for {
			rec := read(reopened, path)
			if rec.Code == http.StatusOK {
				next := checkpoint(rec)
				if next.Root != first.Root || next.Size != first.Size ||
					next.Signatures[0].Timestamp <= latest || next.Signatures[1].Timestamp <= latest {
					t.Fatal("restarted signer changed the head or did not renew both times")
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("expired checkpoint did not recover")
			}
			time.Sleep(50 * time.Millisecond)
		}
		for read(reopened, pathV3).Code != http.StatusOK {
			if time.Now().After(deadline) {
				t.Fatal("expired v3 checkpoint did not recover")
			}
			time.Sleep(50 * time.Millisecond)
		}
		afterV3 := v3(reopened, &ldp.LocalHead{Size: first.Size, Root: first.Root})
		if afterV3.Snapshot == beforeV3.Snapshot || afterV3.Checkpoint.Size != first.Size || afterV3.Checkpoint.Root != first.Root ||
			afterV3.Checkpoint.Signatures[0].Timestamp <= latest || afterV3.Checkpoint.Signatures[1].Timestamp <= latest {
			t.Fatal("v3 restart failed to reattest the same tree")
		}
		if reopened.mtc.gate.available() {
			t.Fatal("proof refresh silently reopened failed issuance")
		}
		recovered, found, err := reopened.mtc.runtime.Issuer.StoredACMECertificate(request)
		if err != nil || !found || !bytes.Equal(recovered, standalone) {
			t.Fatal("stored emission changed across restart", err)
		}
	}, faults.wrap)
}
