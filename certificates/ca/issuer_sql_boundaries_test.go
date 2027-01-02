//go:build bigfoot_ra_faults

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

// Only scheduling and observation cross this test pipe. There is no shared
// signer, assertion of readiness or authorization decision in the parent.
type issuerCut struct {
	mu      sync.Mutex
	point   racut.Point
	release chan struct{}
	count   map[racut.Point]int
}

func (b *issuerCut) observe(point racut.Point) error {
	b.mu.Lock()
	b.count[point]++
	if b.point != point {
		b.mu.Unlock()
		return nil
	}
	b.point = ""
	gate := b.release
	b.mu.Unlock()
	fmt.Println("ISSUER blocked", point)
	select {
	case <-gate:
		return nil
	case <-time.After(60 * time.Second):
		return context.DeadlineExceeded
	}
}

func init() {
	interruptGuidedActivation = killGuidedInitiator
	attachIssuerProbe = func(t *testing.T, instance *CA, owned *LocalIssuerService, scope registry.Digest) func(string) bool {
		b := &issuerCut{count: map[racut.Point]int{}}
		racut.ObserveChild(func(point racut.Point) {
			if err := b.observe(point); err != nil {
				panic("issuer test observer timed out")
			}
		})
		h := instance.srv.Handler
		instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(racut.With(r.Context(), b.observe)))
		})
		return func(command string) bool {
			arg, detail, _ := strings.Cut(command, " ")
			switch arg {
			case "arm":
				b.mu.Lock()
				require.Nil(t, b.release)
				b.point = racut.Point(detail)
				b.release = make(chan struct{})
				b.mu.Unlock()
				fmt.Println("ISSUER armed")
			case "resume":
				b.mu.Lock()
				close(b.release)
				b.release = nil
				b.mu.Unlock()
				fmt.Println("ISSUER resumed")
			case "count":
				b.mu.Lock()
				fmt.Println("ISSUER calls", b.count[racut.Point(detail)])
				b.mu.Unlock()
			case "revoked":
				_, err := owned.store.Revocation(uuid.MustParse(detail))
				require.NoError(t, err)
				fmt.Println("ISSUER revoked")
			case "publish":
				go func() {
					ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
					defer cancel()
					if err := instance.auth.ScopedLists().Publish(racut.With(ctx, b.observe), scope); err != nil {
						fmt.Println("ISSUER refused")
						return
					}
					fmt.Println("ISSUER published")
				}()
			default:
				return false
			}
			return true
		}
	}
}

func (p *issuerProcess) send(t *testing.T, msg string) {
	t.Helper()
	_, err := io.WriteString(p.input, msg+"\n")
	require.NoError(t, err)
}
func (p *issuerProcess) expect(t *testing.T, msg, event string) {
	t.Helper()
	p.send(t, msg)
	require.Equal(t, event, p.event(t), msg)
}

type activePair struct {
	f           bootstrapFixture
	service     IssuerServiceFile
	a, b        *issuerProcess
	left, right transitionClient
	other       string
	otherPublic string
}

func startActivePair(t *testing.T, target testutil.SQLBackend) activePair {
	t.Helper()
	return startPairWithTransport(t, target, nil)
}
func startPairWithTransport(t *testing.T, target testutil.SQLBackend, via *testutil.SQLBackend) activePair {
	t.Helper()
	return startPairWithSource(t, target, via, false)
}
func startPairWithSource(t *testing.T, target testutil.SQLBackend, via *testutil.SQLBackend, token bool) activePair {
	t.Helper()
	f, service := sharedServiceSource(t, target, token)
	next, ref := sharedServiceSuccessor(t, f, service)
	for _, listener := range f.listeners {
		require.NoError(t, listener.Close())
	}
	x := issuerProcessInput{Config: f.cfg, Service: service, Engine: target.Name, Next: &next, Candidate: ref, Scope: f.scope, Probe: true}
	a := startIssuerProcess(t, x)
	other := *f.cfg
	other.Address = secondaryAddress(t, f.cfg.Address)
	other.InsecureAddress = secondaryAddress(t, f.cfg.InsecureAddress)
	other.ACMEAddress = secondaryAddress(t, f.cfg.ACMEAddress)
	x.Config = &other
	x.Service = secondReplicaFiles(t, service, f.doc.Policies.Certificates[0].Scope.Signer)
	x.Service.ReplicaID = f.doc.Replicas.Members[1]
	if via != nil {
		x.Partition = true
		host := *x.Service.RegistryDatabase
		host.DataSourceFile = filepath.Join(t.TempDir(), "endpoint")
		require.NoError(t, os.WriteFile(host.DataSourceFile, []byte(via.DSN), 0600))
		maintenancetest.PrivateFile(t, host.DataSourceFile)
		x.Service.RegistryDatabase = &host
	}
	b := startIssuerProcess(t, x)
	require.NotEqual(t, a.process.Pid, b.process.Pid)
	root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	left := newTransitionClient(t, f.cfg, pool, f.signer)
	right := newTransitionClient(t, f.cfg, pool, f.signer)
	right.http.Transport.(*http.Transport).DialContext = issuerDial(other.Address)
	t.Logf("pair=%d/%d engine=%s epoch=%d N=%d candidate=%x", a.process.Pid, b.process.Pid, target.Name, service.RegistryConfiguration.Epoch, service.Revision.Number, ref)
	return activePair{f, service, a, b, left, right, other.ACMEAddress, other.InsecureAddress}
}
func (p activePair) close(t *testing.T) { p.b.stop(t); p.a.stop(t) }

// A restored transport can still have a closed idle connection in the pool.
// Only the read may start on a new connection. Never repeat its callback.
func testIdleRegistryRead(t *testing.T, target testutil.SQLBackend) {
	via, disconnect := testutil.PartitionableSQL(t, target)
	db, err := nosql.New(target.Name, via.DSN, nosql.WithMaxOpenConns(1))
	if err != nil {
		t.Fatal("opening isolated NoSQL store failed")
	}
	defer func() { require.NoError(t, db.Close()) }()
	store := db.(database.AtomicStore)
	limits := database.TransactionLimits{MaxKeyBytes: 1024, MaxValueBytes: 1024}
	calls := 0
	read := func(tx database.ReadTransaction) error {
		calls++
		_, err := tx.TableExists([]byte("bigfoot_registry_probe"))
		return err
	}
	require.NoError(t, store.View(t.Context(), limits, read))
	disconnect(true)
	disconnect(false)
	require.NoError(t, store.View(t.Context(), limits, read))
	require.Equal(t, 2, calls)

	err = store.View(t.Context(), limits, func(database.ReadTransaction) error {
		calls++
		return io.EOF
	})
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, 3, calls)
	disconnect(true)
	require.Error(t, store.View(t.Context(), limits, read))
	require.Equal(t, 3, calls)
}

func TestIssuerSharedTransport(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			t.Run("idle-read", func(t *testing.T) { testIdleRegistryRead(t, target) })
			t.Run("lag", func(t *testing.T) {
				via, disconnect := testutil.PartitionableSQL(t, target)
				pair := startPairWithTransport(t, target, &via)
				pair.b.expect(t, "stage", "staged")
				pair.a.expect(t, "stage", "staged")
				pair.b.expect(t, "check-acme", "read-ok")
				disconnect(true)
				pair.b.expect(t, "check-acme-offline", "read-offline")
				pair.left.issue(t, "available.example", false, pair.f.generation, http.StatusCreated)
				pair.a.expect(t, "activate", "activated")
				refused := pair.right.issue(t, "unreachable.example", false, pair.f.generation, http.StatusServiceUnavailable)
				require.Equal(t, uuid.Nil, refused.id)
				pair.b.expect(t, "count "+string(racut.NativeSigning), "calls 0")
				disconnect(false)
				pair.b.expect(t, "observe-lag", "lagging")
				// The issuer registry and authorization backend have separate
				// connection pools. Establish read readiness on both before
				// testing policy denial with the single-use credential.
				pair.b.expect(t, "await-acme", "read-ok")
				pair.right.issue(t, "reconnected.example", false, pair.f.generation, http.StatusForbidden)
				pair.b.expect(t, "current", "current")
				pair.b.expect(t, "count "+string(racut.NativeSigning), "calls 0")
				pair.close(t)
			})
			t.Run("lost-before-signature", func(t *testing.T) { testLostSignature(t, target, false, racut.NativeSigning) })
			t.Run("lost-result", func(t *testing.T) { testLostSignature(t, target, false, racut.NativeSigned) })
		})
	}
}

func TestIssuerTokenLostResult(t *testing.T) {
	if os.Getenv("BIGFOOT_PKCS11_TEST_MODULE") == "" {
		t.Skip("isolated PKCS#11 fixture required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) { testLostSignature(t, target, true, racut.NativeSigned) })
	}
}

func testLostSignature(t *testing.T, target testutil.SQLBackend, token bool, point racut.Point) {
	t.Helper()
	via, disconnect := testutil.PartitionableSQL(t, target)
	p := startPairWithSource(t, target, &via, token)
	p.a.expect(t, "stage", "staged")
	p.b.expect(t, "stage", "staged")
	p.b.expect(t, "arm "+string(point), "armed")
	done := make(chan observedLeaf, 1)
	go func() {
		defer close(done)
		done <- p.right.issue(t, "lost.example", false, p.f.generation, http.StatusServiceUnavailable)
	}()
	require.Equal(t, "blocked "+string(point), p.b.event(t))
	// Include an active ACME store connection in the partition. Shutdown
	// must still retire its finalizer after connectivity returns.
	p.b.expect(t, "check-acme", "read-ok")
	disconnect(true)
	p.left.issue(t, "independent.example", false, p.f.generation, http.StatusCreated)
	p.b.expect(t, "resume", "resumed")
	lost := <-done
	require.NotEqual(t, uuid.Nil, lost.id)
	disconnect(false)
	p.b.expect(t, "count "+string(racut.NativeSigning), "calls 1")
	s, err := openIssuerRegistry(p.service.RegistryDirectory, p.service.RegistryConfiguration, p.service.RegistryDatabase)
	require.NoError(t, err)
	defer s.Close()
	_, err = s.Receipt(lost.id)
	require.ErrorIs(t, err, registry.ErrMissing)
	p.a.expect(t, "busy", "busy")
	p.b.expect(t, "busy", "busy")
	p.a.expect(t, "count "+string(racut.NativeSigning), "calls 1")
	p.b.expect(t, "count "+string(racut.NativeSigning), "calls 1")
	// NativeSigning is before the final NoSQL authorization read.
	// Only a cut at NativeSigned may lose an actual signature.
	signed := "calls 0"
	if point == racut.NativeSigned {
		signed = "calls 1"
	}
	p.b.expect(t, "count "+string(racut.NativeSigned), signed)
	p.close(t)
}

func TestIssuerSQLBoundaries(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			t.Run("concurrent", func(t *testing.T) { testConcurrentIssuers(t, target) })
			t.Run("withdraw", func(t *testing.T) {
				p := startActivePair(t, target)
				p.a.expect(t, "stage", "staged")
				p.b.expect(t, "stage", "staged")
				p.a.send(t, "activate")
				p.b.send(t, "withdraw")
				require.Equal(t, "withdrawn", p.b.event(t))
				require.Equal(t, "activated", p.a.event(t))
				head, _ := p.f.state(t)
				require.Equal(t, p.service.Revision.Number+1, head.Number)
				p.right.issue(t, "withdrawn.example", false, p.f.generation, http.StatusServiceUnavailable)
				p.b.expect(t, "count "+string(racut.NativeSigning), "calls 0")
				p.a.expect(t, "activate", "activated")
				after, _ := p.f.state(t)
				require.Equal(t, head, after)
				p.close(t)
			})
			t.Run("compromised", func(t *testing.T) { testCompromisedDelivery(t, target) })
			for _, point := range []racut.Point{racut.NativeReserving, racut.NativeAllocated, racut.NativeSigning, racut.NativeIssued} {
				t.Run(string(point), func(t *testing.T) { testInFlightRestriction(t, target, point) })
			}
		})
	}
}

func TestIssuerPlanInterruptions(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			for _, point := range []racut.Point{racut.PlanActivating, racut.PlanCommitted, racut.PlanPinned} {
				t.Run(string(point), func(t *testing.T) {
					exerciseGuidedTopology(t, binary, registry.Engine(target.Name), true, &target, &target, guidedRun{cut: string(point)})
				})
			}
		})
	}
}

func killGuidedInitiator(t *testing.T, cut string, process **issuerProcess, input issuerProcessInput, other, initiator *AdminClient, review *authority.IssuerPlanView, consent authority.IssuerPlanApproval) *authority.IssuerPlanView {
	t.Helper()
	if cut == "concurrent-apply" {
		return concurrentApply(t, process, input, other, initiator, review, consent)
	}
	ctx := t.Context()
	child := *process
	child.expect(t, "arm "+cut, "armed")
	done := make(chan error, 1)
	go func() { _, err := initiator.ApplyIssuerPlanWithContext(ctx, review.ID, consent); done <- err }()
	require.Equal(t, "blocked "+cut, child.event(t))
	require.NoError(t, child.process.Kill())
	*process = nil
	require.Error(t, <-child.exit)
	var lost *IssuerAdminOutcomeUnknownError
	require.ErrorAs(t, <-done, &lost)
	seen, err := other.GetIssuerPlanWithContext(ctx, review.Name)
	require.NoError(t, err)
	if cut == string(racut.PlanActivating) {
		require.Zero(t, seen.Revision)
	} else {
		require.Equal(t, review.Base+1, seen.Revision)
	}
	*process = startIssuerProcess(t, input)
	// A decision can only be continued under the same approved fingerprint.
	if seen.Revision == 0 {
		seen, err = initiator.ApplyIssuerPlanWithContext(ctx, review.ID, consent)
		require.NoError(t, err)
	}
	require.Equal(t, review.Base+1, seen.Revision)
	for _, c := range []*AdminClient{other, initiator} {
		got, e := c.ApplyIssuerPlanWithContext(ctx, review.ID, consent)
		require.NoError(t, e)
		require.Equal(t, seen.Revision, got.Revision)
		require.Equal(t, seen.Decision, got.Decision)
		require.Equal(t, seen.Candidate, got.Candidate)
		require.True(t, got.Adopted)
	}
	assertActiveCheckpoint(t, input.RuntimeFile, seen)
	t.Logf("cut=%s revision=%d", cut, seen.Revision)
	return seen
}

func testConcurrentIssuers(t *testing.T, target testutil.SQLBackend) {
	p := startActivePair(t, target)
	gen := p.f.generation
	p.a.expect(t, "arm "+string(racut.NativeSigning), "armed")
	result := make(chan observedLeaf, 1)
	go func() {
		defer close(result)
		result <- p.left.issue(t, "parallel.example", false, gen, http.StatusCreated)
	}()
	require.Equal(t, "blocked "+string(racut.NativeSigning), p.a.event(t))
	independent := p.right.issue(t, "independent.example", false, gen, http.StatusCreated)
	p.a.expect(t, "resume", "resumed")
	issued := <-result
	require.NotNil(t, issued.cert)
	require.NotEqual(t, issued.id, independent.id)
	require.NotEqual(t, issued.cert.SerialNumber, independent.cert.SerialNumber)
	require.NoError(t, issued.cert.CheckSignatureFrom(issued.issuer))
	require.NoError(t, independent.cert.CheckSignatureFrom(independent.issuer))
	p.right.revoke(t, issued)
	p.a.expect(t, "revoked "+issued.id.String(), "revoked")
	p.a.expect(t, "count "+string(racut.NativeSigning), "calls 1")
	p.b.expect(t, "count "+string(racut.NativeSigning), "calls 1")
	t.Logf("cross-revocation=%s independent=%s", issued.id, independent.id)
	shared := exerciseSharedOrder(t, p.f, target, p.other, "shared.example.test", finalizeBoth)
	left := exerciseSharedOrder(t, p.f, target, p.other, "first.example.test", finalizeFirst)
	right := exerciseSharedOrder(t, p.f, target, p.other, "second.example.test", finalizeSecond)
	for _, cert := range []*x509.Certificate{shared, left, right} {
		require.NoError(t, cert.CheckSignatureFrom(issued.issuer))
		require.NotZero(t, cert.SerialNumber.Cmp(issued.cert.SerialNumber))
		require.NotZero(t, cert.SerialNumber.Cmp(independent.cert.SerialNumber))
	}
	require.NotZero(t, left.SerialNumber.Cmp(right.SerialNumber))
	require.NotZero(t, shared.SerialNumber.Cmp(left.SerialNumber))
	require.NotZero(t, shared.SerialNumber.Cmp(right.SerialNumber))
	testConcurrentLists(t, p, issued, independent)
	p.close(t)
}

func testConcurrentLists(t *testing.T, p activePair, issued, independent observedLeaf) {
	e := transitionIssuer{url: "http://" + p.f.cfg.InsecureAddress + "/crl/first", cert: issued.issuer}
	before, err := x509.ParseRevocationList(p.left.readList(t, e))
	require.NoError(t, err)
	p.a.expect(t, "arm "+string(racut.CRLSigning), "armed")
	p.a.expect(t, "publish", "blocked "+string(racut.CRLSigning))
	p.b.expect(t, "publish", "refused")
	p.b.expect(t, "count "+string(racut.CRLSigning), "calls 0")
	p.right.revoke(t, independent)
	p.a.expect(t, "resume", "resumed")
	require.Equal(t, "published", p.a.event(t))
	first, err := x509.ParseRevocationList(p.left.readList(t, e))
	require.NoError(t, err)
	require.Equal(t, before.Number.Uint64()+1, first.Number.Uint64())
	p.b.expect(t, "publish", "published")
	last, err := x509.ParseRevocationList(p.left.readList(t, e))
	require.NoError(t, err)
	require.Equal(t, first.Number.Uint64()+1, last.Number.Uint64())
	require.NoError(t, last.CheckSignatureFrom(issued.issuer))
	require.Len(t, last.RevokedCertificateEntries, 2)
	for _, v := range []observedLeaf{issued, independent} {
		found := false
		for _, entry := range last.RevokedCertificateEntries {
			found = found || entry.SerialNumber.Cmp(v.cert.SerialNumber) == 0
		}
		require.True(t, found)
	}
	// A new issuance restriction must preserve both prior revocations.
	p.a.expect(t, "stage", "staged")
	p.b.expect(t, "stage", "staged")
	p.a.expect(t, "activate", "activated")
	head, _ := p.f.state(t)
	require.Equal(t, p.service.Revision.Number+1, head.Number)
	p.a.expect(t, "publish", "published")
	published := p.left.readList(t, e)
	// Keep the signed distribution point while querying B's public listener.
	transport := p.right.http.Transport.(*http.Transport).Clone()
	transport.DialContext = issuerDial(p.otherPublic)
	reader := transitionClient{http: &http.Client{Transport: transport, Timeout: p.right.http.Timeout, CheckRedirect: p.right.http.CheckRedirect}}
	defer reader.http.CloseIdleConnections()
	require.Equal(t, published, reader.readList(t, e))
	after, err := x509.ParseRevocationList(published)
	require.NoError(t, err)
	require.NoError(t, after.CheckSignatureFrom(issued.issuer))
	require.Equal(t, last.Number.Uint64()+1, after.Number.Uint64())
	require.Len(t, after.RevokedCertificateEntries, 2)
	require.ElementsMatch(t, []string{issued.cert.SerialNumber.String(), independent.cert.SerialNumber.String()}, []string{after.RevokedCertificateEntries[0].SerialNumber.String(), after.RevokedCertificateEntries[1].SerialNumber.String()})
	t.Logf("CRL=%s -> %s -> %s -> %s", before.Number, first.Number, last.Number, after.Number)
}

func testInFlightRestriction(t *testing.T, target testutil.SQLBackend, point racut.Point) {
	p := startActivePair(t, target)
	gen := p.f.generation
	p.a.expect(t, "stage", "staged")
	p.b.expect(t, "stage", "staged")
	p.b.expect(t, "arm "+string(point), "armed")
	want := http.StatusForbidden
	if point == racut.NativeAllocated {
		want = http.StatusServiceUnavailable
	}
	if point == racut.NativeSigning || point == racut.NativeIssued {
		want = http.StatusCreated
	}
	done := make(chan observedLeaf, 1)
	go func() { defer close(done); done <- p.right.issue(t, "inflight.example", false, gen, want) }()
	require.Equal(t, "blocked "+string(point), p.b.event(t))
	if point == racut.NativeSigning {
		// Dispatch already committed. An unresolved effect prevents this cutover.
		p.a.expect(t, "busy", "busy")
		still, _ := p.f.state(t)
		require.Equal(t, p.service.Revision, still)
		p.b.expect(t, "resume", "resumed")
	}
	var result observedLeaf
	if point == racut.NativeSigning {
		result = <-done
	}
	p.a.expect(t, "activate", "activated")
	head, _ := p.f.state(t)
	require.Equal(t, p.service.Revision.Number+1, head.Number)
	if point != racut.NativeSigning {
		p.b.expect(t, "resume", "resumed")
		result = <-done
	}
	if want != http.StatusForbidden {
		require.NotEqual(t, uuid.Nil, result.id)
		s, err := openIssuerRegistry(p.service.RegistryDirectory, p.service.RegistryConfiguration, p.service.RegistryDatabase)
		require.NoError(t, err)
		defer s.Close()
		recorded, err := s.Receipt(result.id)
		if want == http.StatusCreated {
			require.NoError(t, err)
			require.NotNil(t, result.cert)
			require.Equal(t, result.cert.Raw, recorded.Leaf)
			require.NoError(t, result.cert.CheckSignatureFrom(result.issuer))
		} else {
			require.ErrorIs(t, err, registry.ErrMissing)
		}
		t.Logf("operation=%s status=%d", result.id, want)
	}
	p.right.issue(t, "late.example", false, gen, http.StatusForbidden)
	p.b.expect(t, "current", "current")
	calls := 0
	if point == racut.NativeSigning || point == racut.NativeIssued {
		calls = 1
	}
	p.b.expect(t, "count "+string(racut.NativeSigning), fmt.Sprint("calls ", calls))
	t.Logf("N=%d receipt=%x signerCalls=%d", head.Number, head.Candidate, calls)
	p.close(t)
}

func testCompromisedDelivery(t *testing.T, target testutil.SQLBackend) {
	p := startActivePair(t, target)
	key := transitionKey(t, false)
	gen := p.f.generation
	first := p.left.issueWithKey(t, "original.example", key, gen, http.StatusCreated)
	p.b.expect(t, "arm "+string(racut.NativeIssued), "armed")
	done := make(chan observedLeaf, 1)
	go func() {
		defer close(done)
		done <- p.right.issueWithKey(t, "pending.example", key, gen, http.StatusServiceUnavailable)
	}()
	require.Equal(t, "blocked "+string(racut.NativeIssued), p.b.event(t))
	p.left.post(t, "revoke", first.id.String(), map[string]any{}, map[string]any{
		"issuanceId": first.id.String(), "serial": first.cert.SerialNumber.String(), "passive": true, "reasonCode": 1,
	}, http.StatusOK)
	p.b.expect(t, "resume", "resumed")
	result := <-done
	require.NotEqual(t, uuid.Nil, result.id)
	s, err := openIssuerRegistry(p.service.RegistryDirectory, p.service.RegistryConfiguration, p.service.RegistryDatabase)
	require.NoError(t, err)
	defer s.Close()
	record, err := s.Receipt(result.id)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(record.Leaf)
	require.NoError(t, err)
	require.Equal(t, first.cert.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo)
	require.NoError(t, leaf.CheckSignatureFrom(first.issuer))
	p.b.expect(t, "count "+string(racut.NativeSigning), "calls 1")
	t.Logf("compromised=%s withheld=%s", first.id, result.id)
	p.close(t)
}
