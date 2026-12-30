// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

type mtcRevocationPair struct {
	standalone, relative       *x509.Certificate
	standaloneURL, relativeURL string
	key                        ed25519.PrivateKey
	requestID                  [32]byte
	subtree                    certificate.TrustedSubtree
}

// Use a preauthorized order to isolate revocation from ACME challenges,
// renewal and rekey. Finalization and both downloads use the HTTPS routes.
func issueRevocationPair(t *testing.T, ca *CA, client *ACMEClient, baseURL string) mtcRevocationPair {
	t.Helper()
	account, prov, err := mtcACMEAccountRouteIdentity(client)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	order := &acme.Order{
		AccountID:     account,
		ProvisionerID: prov,
		Identifiers:   []acme.Identifier{{Type: acme.IP, Value: "127.0.0.1"}},
		Status:        acme.StatusReady,
		ExpiresAt:     now.Add(time.Hour),
		NotBefore:     now.Add(-time.Minute),
		NotAfter:      now.Add(time.Hour),
	}
	authorization := &acme.Authorization{
		AccountID:  account,
		Identifier: order.Identifiers[0],
		Status:     acme.StatusValid,
		ExpiresAt:  order.ExpiresAt,
	}
	ctx := context.Background()
	db := acme.MustDatabaseFromContext(ca.srv.BaseContext(nil))
	if err := db.CreateAuthorization(ctx, authorization); err != nil {
		t.Fatal(err)
	}
	order.AuthorizationIDs = []string{authorization.ID}
	if err := db.CreateOrder(ctx, order); err != nil {
		t.Fatal(err)
	}
	orderURL := baseURL + "/order/" + order.ID
	if err := client.FinalizeMTCOrder(orderURL+"/finalize", csr); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		order, err = db.GetOrder(ctx, order.ID)
		if err != nil {
			t.Fatal(err)
		}
		if order.Status == acme.StatusValid {
			break
		}
		if order.Status != acme.StatusProcessing || time.Now().After(deadline) {
			t.Fatalf("order not completed: %s", order.Status)
		}
		time.Sleep(25 * time.Millisecond)
	}
	public, err := client.FetchMTCOrder(orderURL, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := client.FetchMTCBundle(public.CertificateURL, 64<<10)
	if err != nil || bundle.AlternateError != nil || len(bundle.AlternateURLs) != 1 {
		t.Fatalf("standalone and alternate: %v / %v", err, bundle.AlternateError)
	}
	read := func(b MTCBundle) *x509.Certificate {
		_, rest := pem.Decode(b.PEM)
		block, _ := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatal("leaf not returned")
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	pair := mtcRevocationPair{standalone: read(bundle), key: key, requestID: order.MTC.RequestID}
	pair.standaloneURL = public.CertificateURL
	pair.relativeURL = bundle.AlternateURLs[0]
	for {
		alternate, err := client.FetchMTCBundle(bundle.AlternateURLs[0], 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		if !alternate.Pending {
			pair.relative = read(alternate)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("landmark not allocated")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if pair.standalone.SerialNumber.Cmp(pair.relative.SerialNumber) != 0 ||
		bytes.Equal(pair.standalone.Raw, pair.relative.Raw) ||
		!bytes.Equal(pair.standalone.RawTBSCertificate, pair.relative.RawTBSCertificate) {
		t.Fatal("expected different encodings of the same issuance")
	}
	return pair
}

func TestMTCRevocationRepresentations(t *testing.T) {
	runMTCRevocations(t, true, 8)
}

func TestMTCRevocationDeferredCRL(t *testing.T) {
	runMTCRevocations(t, false, 8)
}

func TestMTCRevocationPublicationFailure(t *testing.T) {
	// A one-entry CRL cannot carry both persisted revocations.
	runMTCRevocations(t, true, 1)
}

func runMTCRevocations(t *testing.T, generateOnRevoke bool, maxEntries int) {
	t.Helper()
	runConfiguredMTCServiceCase(t, nil, func(cfg *config.Config) {
		cfg.MTC.Lifecycle = nil
		cfg.MTC.MaxCRLEntries = maxEntries
		cfg.CRL = &config.CRLConfig{
			Enabled:          true,
			GenerateOnRevoke: generateOnRevoke,
			CacheDuration:    &provisioner.Duration{Duration: 5 * time.Minute},
		}
	}, func(t *testing.T, ca *CA, err error, cfg *config.Config, internal mtcOptions, listeners []net.Listener) {
		if err != nil {
			t.Fatal(err)
		}
		workers := make(chan error, 1)
		go func() { workers <- ca.mtc.run(context.Background()) }()
		server := make(chan error, 1)
		go func() { server <- ca.acmeSrv.Serve(listeners[1]) }()
		deadline := time.Now().Add(10 * time.Second)
		for !ca.mtc.gate.available() {
			if time.Now().After(deadline) {
				t.Fatal("MTC issuer did not start")
			}
			time.Sleep(10 * time.Millisecond)
		}
		stop := func() {
			t.Helper()
			if err := ca.Stop(); err != nil {
				t.Fatal(err)
			}
			if err := <-workers; err != nil {
				t.Fatal(err)
			}
			if err := <-server; err != http.ErrServerClosed {
				t.Fatalf("ACME shutdown: %v", err)
			}
		}
		base := cfg.ACMEPublicURL + "/acme/mtc-test"
		client, err := NewACMEClient(base+"/directory", nil, WithRootFile(cfg.MTC.TransportRoot))
		if err != nil {
			t.Fatal(err)
		}
		first := issueRevocationPair(t, ca, client, base)
		second := issueRevocationPair(t, ca, client, base)
		if first.standalone.SerialNumber.Cmp(second.standalone.SerialNumber) == 0 {
			t.Fatal("duplicate issuance")
		}
		status := func(pair mtcRevocationPair, want bool) {
			t.Helper()
			revoked, err := ca.auth.IsRevoked(pair.standalone.SerialNumber.String())
			if err != nil || revoked != want {
				t.Fatalf("revoked=%v expected=%v error=%v", revoked, want, err)
			}
		}
		trust := internal.Runtime.Trust
		note, err := internal.Runtime.Mirror.(caTestMirror).replica.CheckpointNote()
		if err != nil {
			t.Fatal(err)
		}
		first.subtree = revocationSubtree(t, ca, first, trust, note)
		second.subtree = revocationSubtree(t, ca, second, trust, note)
		checkRevocationCRL(t, ca, trust, first, false)
		checkRevocationCRL(t, ca, trust, second, false)
		rejectUnboundRevocations(t, ca, client, base, cfg.MTC.TransportRoot, first, second, trust, status)
		checkMTCRevocationStoredBinding(t, ca, client, first)
		if err := client.RevokeMTCCertificate(first.relative.Raw, nil); err != nil {
			t.Fatal(err)
		}
		status(first, true)
		status(second, false)
		if !generateOnRevoke {
			checkRevocationCRL(t, ca, trust, first, false)
			// Invoke the ordinary periodic writer without a timing-dependent wait.
			if err := ca.mtc.crlRefresh(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		checkRevocationCRL(t, ca, trust, first, true)
		checkRevocationCRL(t, ca, trust, second, false)
		if maxEntries == 1 {
			err := client.RevokeMTCCertificate(second.relative.Raw, nil)
			var problem *acme.Error
			if !errors.As(err, &problem) || problem.Type != "urn:ietf:params:acme:error:serverInternal" ||
				problem.Detail != authority.ErrMTCRevocationPersisted.Error() {
				t.Fatalf("publication outcome: %v", err)
			}
			status(second, true)
			checkRevocationCRL(t, ca, trust, first, true)
			checkRevocationCRL(t, ca, trust, second, false)
			err = client.RevokeMTCCertificate(second.standalone.Raw, nil)
			if !errors.As(err, &problem) || problem.Type != "urn:ietf:params:acme:error:alreadyRevoked" {
				t.Fatalf("post-failure repeat: %v", err)
			}
			stop()
			return
		}
		roots := x509.NewCertPool()
		rootPEM, err := os.ReadFile(cfg.MTC.TransportRoot)
		if err != nil || !roots.AppendCertsFromPEM(rootPEM) {
			t.Fatalf("test service root: %v", err)
		}
		revoker, err := NewGenericACMERevocationClientWithContext(context.Background(), GenericACMERevocationClientConfig{
			DirectoryURL: base + "/directory",
			RootCAs:      roots,
			Timeout:      5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		key := &jose.JSONWebKey{Key: second.key, Algorithm: "EdDSA"}
		target, alternate := second.standalone, second.relative
		if !generateOnRevoke {
			target, alternate = alternate, target
		}
		if err := revoker.RevokeCertificateWithCertificateKeyContext(context.Background(),
			target, key, nil); err != nil {
			t.Fatalf("certificate-key revocation: %v", err)
		}
		status(second, true)
		if !generateOnRevoke {
			checkRevocationCRL(t, ca, trust, second, false)
			if err := ca.mtc.crlRefresh(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		checkRevocationCRL(t, ca, trust, first, true)
		checkRevocationCRL(t, ca, trust, second, true)
		for _, repeat := range []*x509.Certificate{first.standalone, alternate} {
			err := client.RevokeMTCCertificate(repeat.Raw, nil)
			var problem *acme.Error
			if !errors.As(err, &problem) || problem.Type != "urn:ietf:params:acme:error:alreadyRevoked" {
				t.Errorf("repeat returned %v", err)
			}
		}
		tlsConfig := ca.acmeSrv.TLSConfig.Clone()
		stop()
		ca, err = New(cfg, WithTLSConfig(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: tlsConfig.Certificates,
		}))
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := ca.Stop(); err != nil {
				t.Error(err)
			}
		}()
		status(first, true)
		status(second, true)
		for _, pair := range []mtcRevocationPair{first, second} {
			match, err := ca.mtc.gate.issuer.MatchesCompletedRelative(context.Background(),
				pair.requestID, pair.standalone.Raw, pair.relative.Raw)
			if err != nil || !match {
				t.Fatalf("historical representation after restart: %v %v", match, err)
			}
		}
		checkRevocationCRL(t, ca, trust, first, true)
		checkRevocationCRL(t, ca, trust, second, true)
	})
}

func revocationSubtree(t *testing.T, ca *CA, pair mtcRevocationPair,
	trust certificate.Trust, note []byte,
) certificate.TrustedSubtree {
	t.Helper()
	runtime := ca.mtc.runtime
	number, err := runtime.Issuer.LandmarkNumberForRequest(pair.requestID)
	if err != nil {
		t.Fatal(err)
	}
	previous, current, err := runtime.Journal.LandmarkPair(number)
	if err != nil {
		t.Fatal(err)
	}
	interval, other, err := merkle.Cover(previous.Size, current.Size)
	if err != nil {
		t.Fatal(err)
	}
	index, _, err := runtime.Journal.IssuancePayload(pair.requestID)
	if err != nil {
		t.Fatal(err)
	}
	if index >= interval.End {
		interval = other
	}
	root, err := runtime.Journal.RangeHash(interval.Start, interval.End)
	if err != nil {
		t.Fatal(err)
	}
	published, err := runtime.Journal.Published()
	if err != nil {
		t.Fatal(err)
	}
	consistency, err := runtime.Journal.SubtreeConsistencyProof(interval.Start, interval.End, published.Size)
	if err != nil {
		t.Fatal(err)
	}
	trust.Now = time.Now()
	tree, err := certificate.AuthenticateLandmarkSubtree(note, trust, certificate.LandmarkWindow{
		Number:       number,
		PreviousSize: previous.Size,
		Size:         current.Size,
		Expires:      current.Expires,
	}, interval, root, consistency, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func checkRevocationCRL(t *testing.T, ca *CA, trust certificate.Trust,
	pair mtcRevocationPair, wantRevoked bool,
) {
	t.Helper()
	current, err := ca.auth.GetCertificateRevocationList()
	if err != nil {
		t.Fatal(err)
	}
	list, err := x509.ParseRevocationList(current.Data)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(ca.mtc.gate.MTCIssuerDER())
	if err != nil {
		t.Fatal(err)
	}
	if err := list.CheckSignatureFrom(issuer); err != nil {
		t.Fatal(err)
	}
	trust.Now = time.Now().UTC()
	if list.ThisUpdate.After(trust.Now) || !list.NextUpdate.After(trust.Now) {
		t.Fatal("CRL outside validity")
	}
	count := 0
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(pair.standalone.SerialNumber) == 0 {
			count++
		}
	}
	if count > 1 || (count == 1) != wantRevoked {
		t.Fatalf("CRL occurrences=%d, revoked=%v", count, wantRevoked)
	}
	// Establish that both encodings still verify when the CRL is absent.
	if _, err := certificate.VerifyStandalone(pair.standalone.Raw, trust); err != nil {
		t.Fatal(err)
	}
	if _, err := certificate.VerifyLandmarkRelative(pair.relative.Raw, trust, pair.subtree); err != nil {
		t.Fatal(err)
	}
	trust.Revocation = certificate.RevocationCRLRequired
	trust.CRLDER = current.Data
	trust.MaxCRLBytes = 64 << 10
	trust.MaxCRLEntries = 8
	_, standaloneErr := certificate.VerifyStandalone(pair.standalone.Raw, trust)
	_, relativeErr := certificate.VerifyLandmarkRelative(pair.relative.Raw, trust, pair.subtree)
	if (standaloneErr != nil) != wantRevoked || (relativeErr != nil) != wantRevoked {
		t.Fatalf("expected revoked=%v: standalone=%v alternate=%v", wantRevoked, standaloneErr, relativeErr)
	}
}

// Every denial is followed by a fresh read of both durable statuses.
func rejectUnboundRevocations(t *testing.T, ca *CA, client *ACMEClient, base, root string,
	first, second mtcRevocationPair, trust certificate.Trust, status func(mtcRevocationPair, bool),
) {
	t.Helper()
	foreign, err := NewACMEClient(base+"/directory", nil, WithRootFile(root))
	if err != nil {
		t.Fatal(err)
	}
	checkProblem := func(err error, suffix string) {
		t.Helper()
		var problem *acme.Error
		if !errors.As(err, &problem) || problem.Type != "urn:ietf:params:acme:error:"+suffix {
			t.Fatalf("expected ACME %s, got %v", suffix, err)
		}
		status(first, false)
		status(second, false)
	}
	changed := bytes.Clone(first.relative.Raw)
	changed[len(changed)-1] ^= 1
	checkProblem(client.RevokeMTCCertificate(changed, nil), "malformed")
	proof, err := merkle.ParseProof(second.relative.Signature, trust.Limits.MaxProofBytes, trust.Limits.MaxCosignatures)
	if err != nil {
		t.Fatal(err)
	}
	substituted, err := certificate.Assemble(first.standalone.RawTBSCertificate, proof, trust.Limits)
	if err != nil {
		t.Fatal(err)
	}
	checkProblem(client.RevokeMTCCertificate(substituted, nil), "malformed")
	// Change only the log field in the serial while leaving the DER
	// canonical and the proof intact. No certificate in that log is ours.
	otherLog := bytes.Clone(first.relative.Raw)
	serial := first.relative.SerialNumber.Bytes()
	offset := bytes.Index(otherLog, serial)
	if offset < 0 || len(serial) != 7 || serial[0] != 1 {
		t.Fatal("unexpected log or serial")
	}
	otherLog[offset] = 2
	if _, err := x509.ParseCertificate(otherLog); err != nil {
		t.Fatal(err)
	}
	checkProblem(client.RevokeMTCCertificate(otherLog, nil), "malformed")
	checkProblem(foreign.RevokeMTCCertificate(first.relative.Raw, nil), "unauthorized")
	invalidReason := 7
	checkProblem(client.RevokeMTCCertificate(first.relative.Raw, &invalidReason), "badRevocationReason")
	// An unrelated completed request cannot back a genuine alternate.
	if match, err := ca.mtc.gate.MatchesCompletedRelative(context.Background(),
		second.requestID, first.standalone.Raw, first.relative.Raw); err != nil || match {
		t.Fatalf("substituted request ID matched: %v %v", match, err)
	}
	status(first, false)
	status(second, false)
}
