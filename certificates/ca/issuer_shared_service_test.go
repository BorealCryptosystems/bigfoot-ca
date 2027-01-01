// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

func sharedServiceSetup(t *testing.T, target testutil.SQLBackend) (bootstrapFixture, IssuerServiceFile) {
	t.Helper()
	return sharedServiceSource(t, target, false)
}

func sharedServiceSource(t *testing.T, target testutil.SQLBackend, token bool) (bootstrapFixture, IssuerServiceFile) {
	t.Helper()
	f := sharedBootstrapSource(t, target, true, token)
	acmeListener := budgetListener(t)
	id := enableBoundOrders(t, f.cfg, acmeListener)
	f.listeners = append(f.listeners, acmeListener)
	s, err := openIssuerRegistry(f.doc.Service.RegistryDirectory, f.doc.Service.RegistryConfiguration, f.doc.Service.RegistryDatabase)
	require.NoError(t, err)
	plan, err := f.cfg.ConfiguredIssuerPlan()
	require.NoError(t, err)
	spec := plan.Spec()
	spec.Bindings = append(spec.Bindings, registry.IssuerBinding{Protocol: registry.ACME, Provisioner: id, Fixed: f.generation})
	var selection map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(startupSelectionDocument(t, f.cfg, s, spec), &selection))
	f.cfg.IssuerBindings = selection["issuerBindings"]
	rule := f.doc.Policies.Certificates[0]
	rule.Scope.Protocol, rule.Scope.Provisioner = decision.ACME, id
	f.doc.Policies.Certificates = append(f.doc.Policies.Certificates, rule)
	f.doc.Policies.Revocation = append(f.doc.Policies.Revocation, authority.RevocationGrant{Token: true, Policy: decision.Policy{Scope: rule.Scope, Global: decision.Rights{Revoke: decision.Allow}}})
	require.NoError(t, s.Close())
	prepareSharedAuthorityFixture(t, f.cfg, target)
	writeBootstrap(t, f.file, f.doc)
	ref, err := PrepareInitialIssuerRevision(t.Context(), f.cfg, f.file)
	require.NoError(t, err)
	require.NoError(t, PublishInitialIssuerCRL(t.Context(), f.cfg, f.file, ref, f.scope))
	second := f.doc
	second.Service.ReplicaID = f.doc.Replicas.Members[1]
	second.Service = secondReplicaFiles(t, second.Service, spec.Issuers[0].Profile)
	other := filepath.Join(t.TempDir(), "second.json")
	writeBootstrap(t, other, second)
	require.NoError(t, ConfirmInitialIssuerReplica(t.Context(), f.cfg, other, ref))
	service, err := ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, ref)
	require.NoError(t, err)
	return f, *service
}

// Two OS processes run the unchanged native and ACME handlers. Registry and
// authority/order storage both use actual SQL through NoSQL. No proxy, mock
// signer, shared-memory guard or direct SQL connection participates.
func TestIssuerSharedServiceProcesses(t *testing.T) {
	// Only the re-executed test process has a private input file.
	if file, child := os.LookupEnv("BIGFOOT_ISSUER_PROCESS"); child {
		runIssuerServiceProcess(t, file)
		return
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			f, service := sharedServiceSetup(t, target)
			next, candidate := sharedServiceSuccessor(t, f, service)

			for _, listener := range f.listeners {
				require.NoError(t, listener.Close())
			}
			a := startIssuerProcess(t, issuerProcessInput{Config: f.cfg, Service: service, Engine: target.Name, Next: &next, Candidate: candidate})
			otherConfig := *f.cfg
			otherConfig.Address = secondaryAddress(t, f.cfg.Address)
			otherConfig.InsecureAddress = secondaryAddress(t, f.cfg.InsecureAddress)
			otherConfig.ACMEAddress = secondaryAddress(t, f.cfg.ACMEAddress)
			otherService := secondReplicaFiles(t, service, f.doc.Policies.Certificates[0].Scope.Signer)
			otherService.ReplicaID = f.doc.Replicas.Members[1]
			b := startIssuerProcess(t, issuerProcessInput{Config: &otherConfig, Service: otherService, Engine: target.Name, Next: &next, Candidate: candidate})
			require.NotEqual(t, a.process.Pid, b.process.Pid)
			t.Log("two independent issuer processes confirmed their listener readiness and process identities")
			root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
			require.NoError(t, err)
			roots := x509.NewCertPool()
			roots.AddCert(root)
			left := newTransitionClient(t, f.cfg, roots, f.signer)
			right := newTransitionClient(t, f.cfg, roots, f.signer)
			right.http.Transport.(*http.Transport).DialContext = issuerDial(otherConfig.Address)
			var one, two observedLeaf
			var workers sync.WaitGroup
			workers.Add(2)
			go func() {
				defer workers.Done()
				one = left.issue(t, "first.example", false, f.generation, http.StatusCreated)
			}()
			go func() {
				defer workers.Done()
				two = right.issue(t, "second.example", false, f.generation, http.StatusCreated)
			}()
			workers.Wait()
			if t.Failed() {
				return
			}
			require.NotEqual(t, one.id, two.id)
			require.NotEqual(t, one.cert.SerialNumber.String(), two.cert.SerialNumber.String())
			right.issue(t, "denied.example", true, f.generation, http.StatusForbidden)
			testSharedACME(t, f, target, otherConfig.ACMEAddress)
			for _, p := range []*issuerProcess{a, b} {
				_, err := io.WriteString(p.input, "stage\n")
				require.NoError(t, err)
				require.Equal(t, "staged", p.event(t))
			}
			_, err = io.WriteString(a.input, "activate\n")
			require.NoError(t, err)
			require.Equal(t, "activated", a.event(t))
			right.issue(t, "retired-policy.example", false, f.generation, http.StatusForbidden)
			_, err = io.WriteString(b.input, "current\nactivate\n")
			require.NoError(t, err)
			require.Equal(t, "current", b.event(t))
			require.Equal(t, "activated", b.event(t), "same decision must return its receipt")
			head, _ := f.state(t)
			require.Equal(t, service.Revision.Number+1, head.Number)
			b.stop(t)
			a.stop(t)
		})
	}
}

func secondaryAddress(t *testing.T, address string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	return net.JoinHostPort("127.0.0.2", port)
}

// Test client routing changes only the destination socket. URL, TLS hostname,
// account signature and canonical ACME resources remain unchanged.
func issuerDial(address string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, address)
	}
}

func testSharedACME(t *testing.T, f bootstrapFixture, target testutil.SQLBackend, secondAddress string) {
	exerciseSharedOrder(t, f, target, secondAddress, "order.example.test", finalizeBoth)
}

type finalizeRoute int

const (
	finalizeBoth finalizeRoute = iota
	finalizeFirst
	finalizeSecond
)

func exerciseSharedOrder(t *testing.T, f bootstrapFixture, target testutil.SQLBackend, secondAddress, name string, route finalizeRoute) *x509.Certificate {
	t.Helper()
	directory := f.cfg.ACMEPublicURL + "/" + boundProvisioner + "/directory"
	client, err := NewACMEClientWithAccountAlgorithmContext(t.Context(), directory, nil, jose.ES256, WithRootFile(f.cfg.ServiceTLS.Root))
	require.NoError(t, err)
	t.Cleanup(client.client.CloseIdleConnections)
	second, err := OpenACMEClientWithAccountKeyContext(t.Context(), directory, client.AccountURL(), client.Key, WithRootFile(f.cfg.ServiceTLS.Root))
	require.NoError(t, err)
	t.Cleanup(second.client.CloseIdleConnections)
	transport, ok := second.client.Transport.(*http.Transport)
	require.True(t, ok)
	transport.CloseIdleConnections()
	transport.DialContext = issuerDial(secondAddress)
	writer, reader := client, second
	if route == finalizeSecond {
		writer, reader = second, client
	}
	created, err := writer.NewTrackedOrderContext(t.Context(), []byte(`{"identifiers":[{"type":"dns","value":"`+name+`"}]}`))
	require.NoError(t, err)
	// Challenge validation is unchanged and qualified separately. Persist its
	// actual authorization result through the same NoSQL owner as the server.
	storage, err := nosql.New(target.Name, target.DSN, nosql.WithSQLSchemaValidationOnly())
	if err != nil {
		t.Fatal("NoSQL order observation unavailable")
	}
	t.Cleanup(func() { require.NoError(t, storage.Close()) })
	orders, err := acmedb.New(storage)
	require.NoError(t, err)
	order, err := orders.GetOrder(t.Context(), path.Base(created.ID))
	require.NoError(t, err)
	az, err := orders.GetAuthorization(t.Context(), order.AuthorizationIDs[0])
	require.NoError(t, err)
	az.Status = acme.StatusValid
	require.NoError(t, orders.UpdateValidatedAuthorization(t.Context(), az))
	ready, err := reader.GetOrderContext(t.Context(), created.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusReady, ready.Status)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{name}}, transitionKey(t, false))
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	if route == finalizeBoth {
		start := make(chan struct{})
		finished := make(chan error, 2)
		for _, replica := range []*ACMEClient{client, second} {
			go func() {
				<-start
				finished <- replica.FinalizeOrderContext(t.Context(), ready.FinalizeURL, csr)
			}()
		}
		close(start)
		firstErr, secondErr := <-finished, <-finished
		// A concurrent request may observe processing. At least one must finish;
		// the durable order and receipt below prove exactly one signed result.
		if firstErr != nil && secondErr != nil {
			t.Fatal("both concurrent finalizations failed", firstErr, secondErr)
		}
	} else {
		require.NoError(t, writer.FinalizeOrderContext(t.Context(), ready.FinalizeURL, csr))
	}
	// The other process observes the same result, without another issuance.
	require.NoError(t, reader.FinalizeOrderContext(t.Context(), ready.FinalizeURL, csr))
	final, err := reader.GetOrderContext(t.Context(), created.ID)
	require.NoError(t, err)
	require.Equal(t, acme.StatusValid, final.Status)
	stored, err := orders.GetOrder(t.Context(), order.ID)
	require.NoError(t, err)
	cert, err := orders.GetCertificate(t.Context(), stored.CertificateID)
	require.NoError(t, err)
	require.Equal(t, csr.RawSubjectPublicKeyInfo, cert.Leaf.RawSubjectPublicKeyInfo)
	registryStore, err := openIssuerRegistry(f.doc.Service.RegistryDirectory, f.doc.Service.RegistryConfiguration, f.doc.Service.RegistryDatabase)
	require.NoError(t, err)
	defer registryStore.Close()
	singleACMEReceipt(t, issuerListenerFixture{store: registryStore}, stored, cert.Leaf)
	return cert.Leaf
}

func sharedServiceSuccessor(t *testing.T, f bootstrapFixture, service IssuerServiceFile) (IssuerBootstrapFile, registry.Digest) {
	t.Helper()
	raw, err := json.Marshal(f.doc)
	require.NoError(t, err)
	var next IssuerBootstrapFile
	require.NoError(t, json.Unmarshal(raw, &next))
	next.Service = service
	next.Approval = sha256.Sum256([]byte(uuid.NewString()))
	for i := range next.Policies.Certificates {
		next.Policies.Certificates[i].Global.Issue = decision.Deny
	}
	runtime := filepath.Join(t.TempDir(), "active.json")
	manifest := filepath.Join(t.TempDir(), "next.json")
	writeIssuerDocument(t, runtime, service)
	writeBootstrap(t, manifest, next)
	ref, err := PrepareNextIssuerRevision(t.Context(), f.cfg, f.cfg, runtime, manifest)
	require.NoError(t, err)
	return next, ref
}
