// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	acmeNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	adminNoSQL "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

func guidedCommand(t *testing.T, c issuerAPIClient) func(string, ...string) []byte {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath, passwordPath := filepath.Join(dir, "admin.pem"), filepath.Join(dir, "admin.key"), filepath.Join(dir, "password")
	var chain []byte
	for _, encoded := range c.credentials.x5cCertStrs {
		der, err := base64.StdEncoding.DecodeString(encoded)
		require.NoError(t, err)
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	require.NoError(t, os.WriteFile(certPath, chain, 0600))
	secret := []byte(rand.Text())
	defer clear(secret)
	require.NoError(t, os.WriteFile(passwordPath, secret, 0600))
	_, err := pemutil.Serialize(c.credentials.x5cJWK.Key, pemutil.WithPKCS8(true), pemutil.WithPassword(secret), pemutil.ToFile(keyPath, 0600))
	require.NoError(t, err)
	root, err := filepath.Abs(c.root)
	require.NoError(t, err)
	return func(op string, args ...string) []byte {
		t.Helper()
		if op != "declare" {
			args = append(args, "--ca-url="+c.base, "--root="+root, "--admin-cert="+certPath, "--admin-key="+keyPath, "--admin-password-file="+passwordPath)
		}
		cmd := exec.CommandContext(t.Context(), c.binary, append([]string{"ca", "issuer", op}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "BIGFOOTPATH="+dir, "STEPPATH="+dir)
		result, err := cmd.Output()
		require.NoError(t, err, op)
		return result
	}
}

func TestIssuerGuidedOperatorBoundary(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	socket := filepath.Join(dir, "local")
	require.NoError(t, localEndpoint(socket))
	link := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Symlink(dir, link))
	require.ErrorIs(t, localEndpoint(filepath.Join(link, "local")), ErrIssuerServiceFile)
	require.NoError(t, os.Chmod(dir, 0750))
	require.ErrorIs(t, localEndpoint(socket), ErrIssuerServiceFile)
	require.NoError(t, os.Chmod(dir, 0700))
	require.NoError(t, os.WriteFile(socket, []byte("occupied"), 0600))
	_, err := DeclareIssuerLocal(t.Context(), socket, IssuerLocalDeclaration{Alias: "invalid"})
	require.ErrorIs(t, err, ErrIssuerServiceFile)
	require.ErrorIs(t, localEndpoint("relative/socket"), ErrIssuerServiceFile)
}

func TestIssuerGuidedSDK(t *testing.T) {
	t.Run("same-dn", func(t *testing.T) {
		for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
			t.Run(string(engine), func(t *testing.T) { exerciseGuidedTopology(t, "", engine, false, nil, nil, guidedRun{sameDN: true}) })
		}
	})
	t.Run("same-dn-shared", func(t *testing.T) {
		exerciseGuidedTopology(t, "", registry.Bolt, false, nil, nil, guidedRun{sameDN: true, continuous: true})
	})
	t.Run("existing-target", func(t *testing.T) {
		exerciseGuidedTopology(t, "", registry.Bolt, false, nil, nil, guidedRun{coverage: true})
	})
	exerciseGuidedIssuer(t, "", registry.Bolt, false, nil)
	t.Run("retirement", func(t *testing.T) {
		exerciseGuidedTopology(t, "", registry.Bolt, false, nil, nil, guidedRun{retire: true})
	})
}

func TestIssuerGuidedCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	t.Run("same-dn", func(t *testing.T) {
		for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
			t.Run(string(engine), func(t *testing.T) {
				exerciseGuidedTopology(t, binary, engine, false, nil, nil, guidedRun{sameDN: true})
			})
		}
	})
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			exerciseGuidedIssuer(t, binary, engine, true, nil)
			t.Run("retirement", func(t *testing.T) { exerciseGuidedTopology(t, binary, engine, true, nil, nil, guidedRun{retire: true}) })
		})
	}
}

func TestIssuerGuidedPKCS11(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" || os.Getenv("BIGFOOT_PKCS11_TEST_MODULE") == "" {
		t.Skip("requires the CLI and isolated PKCS#11 fixture")
	}
	exerciseGuidedIssuer(t, binary, registry.Bolt, false, nil)
}

func TestIssuerGuidedSQL(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) { exerciseGuidedIssuer(t, binary, registry.Engine(target.Name), true, &target) })
	}
}

func TestIssuerGuidedSharedSQL(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			exerciseGuidedTopology(t, binary, registry.Engine(target.Name), true, &target, &target, guidedRun{})
		})
	}
}

func guidedInitial(t *testing.T, engine registry.Engine, sql, shared *testutil.SQLBackend, mode guidedRun, peers ...uuid.UUID) issuerFileFixture {
	t.Helper()
	doc, manifest, spki := issuerInitializationFixture(t, engine, "local")
	if sql != nil {
		_, profile, err := decision.ParseSigningKey(spki)
		require.NoError(t, err)
		doc.Source.LocalKeyRef = fixtureLocalPin(t, doc.Source.Local, profile)
		secret := filepath.Join(t.TempDir(), "connection")
		require.NoError(t, os.WriteFile(secret, []byte(sql.DSN), 0600))
		maintenancetest.PrivateFile(t, secret)
		doc.RegistryDatabase = &IssuerRegistryDatabase{Type: sql.Name, DataSourceFile: secret, MaxOpenConns: 4, SQLOperationTimeout: "15s"}
	}
	var extra []string
	if mode.sameDN {
		extra = []string{"limited", "alternate"}
	}
	b := bootstrapWithAdministration(t, doc, manifest, spki, true, shared, extra...)
	if mode.coverage {
		configured, err := b.cfg.ConfiguredIssuerPlan()
		require.NoError(t, err)
		spec := configured.Spec()
		scoped := spec.Bindings[0]
		scoped.Population = "devices"
		principal, err := json.Marshal([]any{scoped.Provisioner, "device.example"})
		require.NoError(t, err)
		scoped.Principals = []registry.Digest{sha256.Sum256(append([]byte("bigfoot/native/principal\x00"), principal...))}
		spec.Bindings = append(spec.Bindings, scoped)
		selection, err := encodeIssuerSelection(spec)
		require.NoError(t, err)
		b.cfg.IssuerBindings = selection.Bindings
		row := b.doc.Policies.Certificates[0]
		row.Scope.Population = scoped.Population
		grant := b.doc.Policies.Revocation[0]
		grant.Policy.Scope = row.Scope
		b.doc.Policies.Certificates = append(b.doc.Policies.Certificates, row)
		b.doc.Policies.Revocation = append(b.doc.Policies.Revocation, grant)
		writeBootstrap(t, b.file, b.doc)
	}
	if sql != nil {
		b.doc.Service.ReplicaID = uuid.New()
		b.doc.Replicas = &registry.ReplicaRequirement{Members: append([]uuid.UUID{b.doc.Service.ReplicaID}, peers...), MaxAgeSeconds: 120}
		writeBootstrap(t, b.file, b.doc)
	}
	ctx := t.Context()
	ref, err := PrepareInitialIssuerRevision(ctx, b.cfg, b.file)
	require.NoError(t, err)
	require.NoError(t, PublishInitialIssuerCRL(ctx, b.cfg, b.file, ref, b.scope))
	for _, id := range peers {
		peer := b.doc
		peer.Service = secondReplicaFiles(t, b.doc.Service, b.doc.Policies.Certificates[0].Scope.Signer)
		peer.Service.ReplicaID = id
		file := filepath.Join(t.TempDir(), "peer.json")
		writeBootstrap(t, file, peer)
		require.NoError(t, ConfirmInitialIssuerReplica(ctx, b.cfg, file, ref))
	}
	current, err := ActivateInitialIssuerRevision(ctx, b.cfg, b.file, ref)
	require.NoError(t, err)
	return issuerFileFixture{cfg: b.cfg, doc: *current, filename: filepath.Join(t.TempDir(), "service.json"), signer: b.signer, generation: b.generation, listeners: b.listeners}
}

// Both services have exclusive local administration stores. Provision the
// same initial public configuration before either service starts. The issuer
// registry and all of its decisions live only in the shared NoSQL database.
func provisionGuidedPeer(t *testing.T, cfg *db.Config) *db.Config {
	t.Helper()
	peer := *cfg
	peer.DataSource = filepath.Join(t.TempDir(), "administration.db")
	src, err := db.OpenForRole(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, src.Shutdown()) }()
	dst, err := db.OpenForRole(&peer)
	require.NoError(t, err)
	defer func() { require.NoError(t, dst.Shutdown()) }()
	seen := map[string]bool{}
	for _, tables := range [][][]byte{{authorityRoleTable}, db.AuthorityTableNames(), adminNoSQL.TableNames(), acmeNoSQL.TableNames()} {
		for _, table := range tables {
			if seen[string(table)] {
				continue
			}
			seen[string(table)] = true
			require.NoError(t, dst.CreateTable(table))
			rows, err := src.List(table)
			require.NoError(t, err)
			for _, row := range rows {
				require.NoError(t, dst.Set(table, row.Key, row.Value))
			}
		}
	}
	return &peer
}

// Stop at the real durable boundary immediately before enrollment or
// finalization. No signer, policy or persistence implementation is replaced.
func reserveGuidedInput(t *testing.T, owner *LocalIssuerService, instance *CA, from uuid.UUID, req authority.IssuerPlanRequest) uuid.UUID {
	t.Helper()
	x := planIntent{Schema: 1, Input: req, From: from}
	if req.KeyAlias != "" {
		prov, err := instance.auth.LoadProvisionerByName(req.Provisioner)
		require.NoError(t, err)
		x.Provisioner, x.Adapter = prov.GetID(), prov.GetType()
		owner.operator.lock.Lock()
		key := owner.operator.keys[req.KeyAlias]
		x.Anchor = owner.operator.roots[req.Root].digest
		owner.operator.lock.Unlock()
		x.SPKI = sha256.Sum256(key.spki)
		x.Key, err = issuerDigest(key.entry.KeyRef)
		require.NoError(t, err)
	}
	raw, err := json.Marshal(x)
	require.NoError(t, err)
	s := owner.store
	head, err := s.CurrentRevision()
	require.NoError(t, err)
	grant := owner.document.Administration[0]
	actor := sha256.Sum256([]byte("issuer-admin/v1\x00" + grant.Authority.String() + "\x00" + grant.AdminAuthority + "\x00" + grant.AdminID + "\x00" + grant.LoginProvisioner))
	v, err := s.ReservePlan(t.Context(), registry.PlanRequest{Alias: req.Name, Authority: s.AuthorityID(), Epoch: s.Epoch(), Base: head, Intent: sha256.Sum256(raw), Payload: string(raw)}, actor)
	require.NoError(t, err)
	require.Zero(t, v.Reference.Version)
	return v.Reference.ID
}

func exerciseGuidedIssuer(t *testing.T, binary string, engine registry.Engine, pq bool, sql *testutil.SQLBackend) {
	exerciseGuidedTopology(t, binary, engine, pq, sql, nil, guidedRun{})
}

func TestIssuerGuidedCatchupSQL(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			exerciseGuidedTopology(t, binary, registry.Engine(target.Name), true, &target, &target, guidedRun{onlyARequired: true})
		})
	}
}

func exerciseGuidedTopology(t *testing.T, binary string, engine registry.Engine, pq bool, sql, shared *testutil.SQLBackend, mode guidedRun) {
	cut := mode.cut
	ctx := t.Context()
	dir, err := os.MkdirTemp("", "guided")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	var peers []uuid.UUID
	withPeer := sql != nil && !mode.sameDN && !mode.retire
	if withPeer {
		peers = []uuid.UUID{uuid.New()}
	}
	// The approved participant set is explicit before any readiness failure.
	requiredPeers := peers
	if mode.onlyARequired {
		requiredPeers = nil
	}
	f := guidedInitial(t, engine, sql, shared, mode, requiredPeers...)
	if mode.retire {
		if f.cfg.AuthorityConfig.Claims == nil {
			f.cfg.AuthorityConfig.Claims = &provisioner.Claims{}
		}
		f.cfg.AuthorityConfig.Claims.MinTLSDur = &provisioner.Duration{Duration: time.Second}
		// Leave time for the SQL round trips before checking the premature
		// retirement refusal. The expiry itself is always observed in real time.
		lifetime := 24 * time.Second
		if sql != nil {
			lifetime = time.Minute
		}
		f.cfg.AuthorityConfig.Claims.DefaultTLSDur = &provisioner.Duration{Duration: lifetime}
	}
	var restore func(*testing.T)
	var older []byte
	var peerDB *db.Config
	if withPeer {
		if shared != nil {
			require.Equal(t, shared.Name, f.cfg.DB.Type)
			peerDB = f.cfg.DB
		} else {
			peerDB = provisionGuidedPeer(t, f.cfg.DB)
		}
		restore = captureGuidedRegistry(t, f.doc)
	}
	socket := filepath.Join(dir, "sock")
	f.doc.OperatorSocket = socket
	maintenancetest.PrivateDirectory(t, filepath.Dir(f.filename))
	var token *IssuerTokenKey
	publicToken := filepath.Join(dir, "token.pub")
	if !pq && binary != "" && !mode.sameDN {
		signer, _, selection, manager, release := issuerTokenTestKey(t)
		token = selection
		f.doc.TokenManagers = []IssuerTokenManager{*manager}
		_, e := pemutil.Serialize(signer.Public(), pemutil.ToFile(publicToken, 0600))
		release()
		require.NoError(t, e)
	}
	g := &f.doc.Administration[0]
	g.PreparePlan, g.LoadPlan, g.PublishPlan, g.Validate, g.Activate, g.Restrict, g.Retire = true, true, true, true, true, true, true
	if mode.sameDN {
		for i := 1; i < len(f.doc.Administration); i++ {
			id := f.doc.Administration[i].AdminID
			f.doc.Administration[i] = *g
			f.doc.Administration[i].AdminID = id
			f.doc.Administration[i].Restrict = i != 1
		}
	}
	writeIssuerDocument(t, f.filename, f.doc)
	owned, err := LoadIssuerService(ctx, f.cfg, f.filename)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owned.Close()) })
	info, err := os.Stat(socket)
	require.NoError(t, err)
	require.Equal(t, os.ModeSocket, info.Mode().Type())
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	instance, err := New(f.cfg, WithQuiet(true), WithIssuerService(owned.Service()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	var verifySignatures func(*testing.T)
	if mode.observeSignatures != nil {
		verifySignatures = mode.observeSignatures(instance)
	}
	var loss issuerResponseLoss
	handler := instance.srv.Handler
	instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/admin/issuer-plans/") && strings.HasSuffix(r.URL.Path, "/apply") && loss.armed.CompareAndSwap(true, false) {
			capture := &issuerDiscardResponse{ResponseWriter: w}
			handler.ServeHTTP(capture, r)
			loss.status.Store(int64(capture.status))
			panic(http.ErrAbortHandler)
		}
		handler.ServeHTTP(w, r)
	})
	roots := serveBudgetListener(t, instance, instance.srv, f.listeners[0])
	root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, err)
	roots.AddCert(root)
	serveBudgetListener(t, instance, instance.insecureSrv, f.listeners[1])
	native := newTransitionClient(t, f.cfg, roots, f.signer)
	start := time.Now()
	measure := func(label string) { t.Logf("timing %s_us=%d", label, time.Since(start).Microseconds()) }
	old := native.issue(t, "before.example", false, f.generation, http.StatusCreated)
	measure("issue_before")
	subject := "operator"
	if shared != nil {
		subject = authority.InitialAdminSubject
	}
	actor := issuerAPIClient{http: native.http, base: "https://" + f.cfg.Address, credentials: issuerFileAdminClient(t, f, subject, old.issuer), root: f.cfg.ServiceTLS.Root, binary: binary}
	admin := actor.credentials
	var peer *AdminClient
	var peerNative transitionClient
	var peerSocket string
	var peerInput issuerProcessInput
	var proc *issuerProcess
	if withPeer {
		other := *f.cfg
		other.DB = peerDB
		other.Address = secondaryAddress(t, f.cfg.Address)
		other.InsecureAddress = secondaryAddress(t, f.cfg.InsecureAddress)
		copy := secondReplicaFiles(t, f.doc, decision.Algorithm{Name: "ECDSA", Curve: "P-256"})
		copy.ReplicaID = peers[0]
		peerSocket = filepath.Join(dir, "second")
		copy.OperatorSocket = peerSocket
		peerInput = issuerProcessInput{Probe: cut != "", Config: &other, Service: copy, Engine: sql.Name, RuntimeFile: filepath.Join(t.TempDir(), "runtime.json")}
		maintenancetest.PrivateDirectory(t, filepath.Dir(peerInput.RuntimeFile))
		writeIssuerDocument(t, peerInput.RuntimeFile, copy)
		proc = startIssuerProcess(t, peerInput)
		older, err = os.ReadFile(peerInput.RuntimeFile + ".revision")
		require.NoError(t, err)
		defer func() {
			if proc != nil {
				proc.stop(t)
			}
		}()
		peer = issuerFileAdminClient(t, f, subject, old.issuer)
		peerNative = newTransitionClient(t, f.cfg, roots, f.signer)
		peerNative.http.Transport.(*http.Transport).DialContext = issuerDial(other.Address)
		peer.client.Client.Transport = peerNative.http.Transport
	}

	original, err := pemutil.ReadCertificate(f.cfg.Root[0])
	require.NoError(t, err)
	require.NoError(t, old.cert.CheckSignatureFrom(old.issuer))
	require.NoError(t, old.issuer.CheckSignatureFrom(original))
	const path = "/issuer-plans"
	wire := actor
	wire.binary = ""
	wire.call(t, "POST", path, `{"name":"E2","anchorFile":"/etc/untrusted"}`, http.StatusBadRequest)
	algorithm := "P-256"
	if pq {
		algorithm = "ML-DSA-65"
	}
	key := transitionKey(t, pq)
	now := time.Now().UTC().Truncate(time.Second)
	tpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "offline"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, key.Public(), key)
	require.NoError(t, err)
	parent, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	anchor, pass, soft := filepath.Join(dir, "root.pem"), filepath.Join(dir, "pass"), filepath.Join(dir, "key")
	encode := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
	require.NoError(t, os.WriteFile(anchor, encode(der), 0600))
	require.NoError(t, os.WriteFile(pass, []byte(rand.Text()), 0600))
	digest := publicHex(sha256.Sum256(der))
	_, err = DeclareIssuerLocal(ctx, socket, IssuerLocalDeclaration{Alias: "R2", AnchorFile: anchor, Fingerprint: publicHex(sha256.Sum256(nil))})
	require.Error(t, err)
	var run func(string, ...string) []byte
	var approvePeerRoot func()
	var checkPeerKey func(*authority.IssuerPlanView, authority.IssuerPlanApproval)
	if binary != "" {
		run = guidedCommand(t, actor)
		run("declare", "--socket="+socket, "--alias=R2", "--anchor-file="+anchor, "--fingerprint="+digest)
		if token != nil {
			run("declare", "--socket="+socket, "--alias=key2", "--store=pkcs11", "--manager="+token.Manager, "--key="+token.Primary, "--public-key="+publicToken)
		} else if sql == nil {
			run("declare", "--socket="+socket, "--alias=key2", "--store=softkms", "--key="+soft, "--password-file="+pass, "--generate="+algorithm)
		} else {
			// Independently provisioned signing material, never uploaded through the API.
			signer := transitionKey(t, pq)
			secret, e := os.ReadFile(pass)
			require.NoError(t, e)
			defer clear(secret)
			_, e = pemutil.Serialize(signer, pemutil.WithPKCS8(true), pemutil.WithPassword(secret), pemutil.ToFile(soft, 0600))
			require.NoError(t, e)
			public := filepath.Join(dir, "public.pem")
			_, e = pemutil.Serialize(signer.Public(), pemutil.ToFile(public, 0600))
			require.NoError(t, e)
			run("declare", "--socket="+socket, "--alias=key2", "--store=file", "--key="+soft, "--password-file="+pass, "--public-key="+public)
			if withPeer {
				// The test operator supplies separately encrypted material to the second
				// service. Only public evidence moves through the registry.
				otherDir := t.TempDir()
				otherSecret := []byte(rand.Text())
				defer clear(otherSecret)
				otherFactor := filepath.Join(otherDir, "factor")
				otherKey := filepath.Join(otherDir, "signer")
				otherRoot := filepath.Join(otherDir, "parent")
				otherPublic := filepath.Join(otherDir, "spki")
				require.NoError(t, os.WriteFile(otherRoot, encode(der), 0600))
				require.NoError(t, os.WriteFile(otherFactor, otherSecret, 0600))
				_, e = pemutil.Serialize(signer.Public(), pemutil.ToFile(otherPublic, 0600))
				require.NoError(t, e)
				_, e = pemutil.Serialize(signer, pemutil.WithPKCS8(true), pemutil.WithPassword(otherSecret), pemutil.ToFile(otherKey, 0600))
				require.NoError(t, e)
				approvePeerRoot = func() {
					run("declare", "--socket="+peerSocket, "--alias=R2", "--anchor-file="+otherRoot, "--fingerprint="+digest)
				}
				if shared == nil || cut != "" {
					approvePeerRoot()
					approvePeerRoot = nil
				} else {
					checkPeerKey = func(plan *authority.IssuerPlanView, decision authority.IssuerPlanApproval) {
						// Same configured name and PIN, different underlying key. Restoration
						// must recover the original binding, never silently replace it.
						original, readErr := os.ReadFile(otherKey)
						require.NoError(t, readErr)
						defer clear(original)
						replacement, marshalErr := pemutil.Serialize(transitionKey(t, pq), pemutil.WithPKCS8(true), pemutil.WithPassword(otherSecret))
						require.NoError(t, marshalErr)
						require.NoError(t, os.WriteFile(otherKey, pem.EncodeToMemory(replacement), 0600))
						_, applyErr := peer.ApplyIssuerPlanWithContext(ctx, plan.ID, decision)
						require.Error(t, applyErr)
						seen, readErr := admin.GetIssuerPlanWithContext(ctx, plan.Name)
						require.NoError(t, readErr)
						require.Zero(t, seen.Revision)
						require.NoError(t, os.WriteFile(otherKey, original, 0600))
					}
				}
				run("declare", "--socket="+peerSocket, "--alias=key2", "--store=file", "--key="+otherKey, "--password-file="+otherFactor, "--public-key="+otherPublic)
			}
		}
	} else {
		_, err = DeclareIssuerLocal(ctx, socket, IssuerLocalDeclaration{Alias: "R2", AnchorFile: anchor, Fingerprint: digest})
		require.NoError(t, err)
		_, err = DeclareIssuerLocal(ctx, socket, IssuerLocalDeclaration{Alias: "key2", Generate: algorithm, Source: &IssuerSourceFile{Software: &IssuerFileKey{Reference: soft, PasswordFile: pass}}})
		require.NoError(t, err)
	}
	dp := "http://" + f.cfg.InsecureAddress + "/crl/second"
	req := authority.IssuerPlanRequest{Name: "E2", Action: "move", Provisioner: "witness", From: old.issuer.Subject.CommonName, Root: "R2", KeyAlias: "key2", KeyType: algorithm, Subject: "E2", DistributionPoint: dp, ParentMaxAge: 3600}
	if mode.sameDN {
		if mode.continuous {
			req.DistributionPoint = old.cert.CRLDistributionPoints[0]
		}
		req.SameDN = true
		req.Subject = req.From
		req.From = f.generation.String()
		limited := issuerFileAdminClient(t, f, "limited", old.issuer)
		_, e := limited.CreateIssuerPlanWithContext(ctx, req)
		var denied *IssuerAdminError
		require.ErrorAs(t, e, &denied)
		require.Equal(t, http.StatusForbidden, denied.HTTPStatus)
		_, e = owned.store.LookupPlan(req.Name)
		require.ErrorIs(t, e, registry.ErrMissing)
	}
	if mode.coverage {
		req.Population = "all"
	}
	if sql == nil && !pq || shared != nil {
		other := wire
		other.credentials = issuerFileAdminClient(t, f, "observer", old.issuer)
		other.call(t, "POST", path, req, http.StatusForbidden)
		other.credentials = nil
		other.call(t, "POST", path, req, http.StatusUnauthorized)
	}
	if sql == nil && !pq && !mode.sameDN {
		wire.call(t, "POST", path, `{"name":"E2","keyAlias":{"reference":"forbidden"}}`, http.StatusBadRequest)
		wire.call(t, "POST", path, `{"name":"E2","name":"E3"}`, http.StatusBadRequest)
		for _, field := range []string{"provisioner", "root", "alias", "subject", "population", "from", "publication", "max-age"} {
			bad := req
			switch field {
			case "provisioner":
				bad.Provisioner = "unknown"
			case "root":
				bad.Root = "unknown"
			case "alias":
				bad.KeyAlias = "unapproved"
			case "subject":
				bad.Subject = req.From
			case "population":
				bad.Population = "missing"
			case "from":
				bad.From = "missing"
			case "max-age":
				bad.ParentMaxAge = ^uint64(0)
			case "publication":
				bad.DistributionPoint = "https://other.invalid/crl"
			}
			_, err = admin.CreateIssuerPlanWithContext(ctx, bad)
			require.Error(t, err, field)
			_, err = owned.store.LookupPlan(req.Name)
			require.ErrorIs(t, err, registry.ErrMissing, field)
		}
	}
	var reserved uuid.UUID
	if binary == "" && !mode.sameDN {
		reserved = reserveGuidedInput(t, owned, instance, f.generation, req)
		observed, e := admin.GetIssuerPlanWithContext(ctx, req.Name)
		require.NoError(t, e)
		require.Equal(t, "reserved", observed.State)
		require.Equal(t, reserved, observed.ID)
		altered := req
		altered.Subject = "unapproved"
		_, e = admin.CreateIssuerPlanWithContext(ctx, altered)
		require.Error(t, e)
		_, _, e = owned.store.EnrollmentCSR(reserved)
		require.ErrorIs(t, e, registry.ErrMissing)
	}
	if mode.interrupt != nil {
		mode.interrupt(t, &proc, peerInput, peer, issuerWriteRequest{create: &req})
	}
	v := new(authority.IssuerPlanView)
	start = time.Now()
	if run != nil && mode.sameDN {
		require.NoError(t, json.Unmarshal(run("plan", "--name=E2", "--action=move", "--provisioner=witness", "--from="+req.From, "--subject="+req.Subject, "--same-dn=true", "--anchor-name=R2", "--key-alias=key2", "--key-type="+algorithm, "--parent-max-age=3600", "--distribution-point="+dp), v))
	} else if run != nil {
		require.NoError(t, json.Unmarshal(run("plan", "--name=E2", "--action=move", "--provisioner=witness", "--from="+req.From, "--subject=E2", "--anchor-name=R2", "--key-alias=key2", "--key-type="+algorithm, "--parent-max-age=3600", "--distribution-point="+dp), v))
	} else {
		v, err = admin.CreateIssuerPlanWithContext(ctx, req)
		require.NoError(t, err)
	}
	measure("plan")
	if binary == "" && !mode.sameDN {
		require.Equal(t, reserved, v.ID)
	}
	again, err := admin.CreateIssuerPlanWithContext(ctx, req)
	require.NoError(t, err)
	require.Equal(t, v, again)
	csr, err := x509.ParseCertificateRequest(v.CSR)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	child := tpl
	child.SerialNumber = big.NewInt(2)
	child.Subject = csr.Subject
	child.RawSubject = csr.RawSubject
	leaf, err := x509.CreateCertificate(rand.Reader, &child, parent, csr.PublicKey, key)
	require.NoError(t, err)
	makeList := func(n int64) []byte {
		b, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(n), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}, parent, key)
		require.NoError(t, e)
		return b
	}
	in := authority.IssuerPlanImport{Name: req.Name, Version: v.Version, Chain: [][]byte{der, der}, ParentCRL: makeList(1)}
	if mode.sameDN {
		in.Chain[1] = leaf
		exerciseSameDN(t, instance, owned, f, admin, run, v, in, old, native, soft, pass)
		return
	}
	_, err = admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
	require.Error(t, err)
	in.Chain[1] = leaf
	if approvePeerRoot != nil {
		_, missing := peer.ImportIssuerPlanWithContext(ctx, v.ID, in)
		require.Error(t, missing)
		pending, readErr := admin.GetIssuerPlanWithContext(ctx, v.Name)
		require.NoError(t, readErr)
		require.Equal(t, "awaiting-import", pending.State)
		require.Equal(t, v.Version, pending.Version)
		approvePeerRoot()
	}
	if mode.interrupt != nil {
		mode.interrupt(t, &proc, peerInput, peer, issuerWriteRequest{plan: v, load: &in})
	}
	start = time.Now()
	if peer != nil {
		v, err = peer.ImportIssuerPlanWithContext(ctx, v.ID, in)
		require.NoError(t, err)
	} else if run != nil {
		file, list := filepath.Join(dir, "chain.pem"), filepath.Join(dir, "crl")
		require.NoError(t, os.WriteFile(file, append(encode(der), encode(leaf)...), 0600))
		require.NoError(t, os.WriteFile(list, in.ParentCRL, 0600))
		v = new(authority.IssuerPlanView)
		require.NoError(t, json.Unmarshal(run("import", "--plan=E2", "--chain="+file, "--parent-crl="+list), v))
	} else {
		v, err = admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
		require.NoError(t, err)
	}
	require.NotEmpty(t, v.Fingerprint)
	measure("import")
	// Cross-interface recovery after a lost response uses the original request
	// version. A changed certificate cannot reuse the same receipt.
	recovered, e := admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
	require.NoError(t, e)
	require.Equal(t, v.Version, recovered.Version)
	require.Equal(t, v.Fingerprint, recovered.Fingerprint)
	changed := in
	changed.Chain = [][]byte{der, der}
	_, e = admin.ImportIssuerPlanWithContext(ctx, v.ID, changed)
	require.Error(t, e)
	require.NotNil(t, v.After)
	require.NotNil(t, v.Before)
	require.Equal(t, publicHex(sha256.Sum256(in.ParentCRL)), v.Evidence)
	require.Len(t, v.Obligations, 1)
	require.Equal(t, uint64(1), v.Obligations[0].Issued)
	require.Equal(t, "unexpired-certificates", v.Obligations[0].LocalClosure)
	var public authority.IssuerPlanView
	require.NoError(t, json.Unmarshal(wire.call(t, "GET", path+"/E2", nil, http.StatusOK), &public))
	require.Equal(t, v.Fingerprint, public.Fingerprint)
	require.Equal(t, v.Before, public.Before)
	require.Equal(t, v.After, public.After)
	if peer == nil {
		require.Equal(t, v, &public)
	}
	if !pq {
		require.NoError(t, os.WriteFile(anchor, encode(leaf), 0600))
		_, err = admin.ApplyIssuerPlanWithContext(ctx, v.ID, authority.IssuerPlanApproval{Name: v.Name, Version: v.Version, Fingerprint: v.Fingerprint})
		require.Error(t, err)
		require.NoError(t, os.WriteFile(anchor, encode(der), 0600))
	}
	approval := authority.IssuerPlanApproval{Name: v.Name, Version: v.Version, Fingerprint: v.Fingerprint}
	in.Version = v.Version
	in.ParentCRL = makeList(2)
	importer := admin
	if peer != nil {
		importer = peer
	}
	v, err = importer.ImportIssuerPlanWithContext(ctx, v.ID, in)
	require.NoError(t, err)
	require.NotEqual(t, approval.Fingerprint, v.Fingerprint)
	_, err = admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
	require.Error(t, err)
	approval.Version = v.Version
	_, err = admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
	require.Error(t, err)
	approval.Fingerprint = v.Fingerprint
	if mode.interrupt != nil {
		mode.interrupt(t, &proc, peerInput, peer, issuerWriteRequest{plan: v, apply: &approval})
	}
	if checkPeerKey != nil {
		checkPeerKey(v, approval)
	}
	if mode.onlyARequired {
		// No eligible replica can serve the target while A's source is absent.
		require.Equal(t, []uuid.UUID{f.doc.ReplicaID}, v.Required.Members)
		require.NoError(t, os.Rename(soft, soft+".hold"))
		_, refused := admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
		require.NoError(t, os.Rename(soft+".hold", soft))
		require.Error(t, refused)
		before, e := owned.store.CurrentRevision()
		require.NoError(t, e)
		require.Equal(t, v.Base, before.Number)
		native.issue(t, "not-ready.example", false, f.generation, http.StatusCreated)
	} else if peer != nil {
		first := peer
		if verifySignatures != nil {
			// A already signed the CSR. Have A prepublish the list on this
			// proposal before B stages the refreshed version below.
			first = admin
		}
		waiting, e := first.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
		require.NoError(t, e)
		require.Equal(t, "waiting-replicas", waiting.State)
		require.Zero(t, waiting.Revision)
		require.Equal(t, v.Fingerprint, waiting.Fingerprint)
		if verifySignatures != nil {
			verifySignatures(t)
		}
		peerNative.issue(t, "during.example", false, f.generation, http.StatusCreated)
		// Refresh parent evidence while only one replica has staged the candidate.
		// The earlier consent and readiness must no longer enable a cutover.
		in.Version = v.Version
		in.ParentCRL = makeList(3)
		v, err = admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
		require.NoError(t, err)
		require.NotEqual(t, approval.Fingerprint, v.Fingerprint)
		_, err = peer.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
		require.Error(t, err)
		approval.Version, approval.Fingerprint = v.Version, v.Fingerprint
		updated, e := peer.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
		require.NoError(t, e)
		require.Equal(t, "waiting-replicas", updated.State)
		require.NotEqual(t, waiting.Candidate, updated.Candidate)
		assertWaitingCheckpoint(t, peerInput.RuntimeFile, updated)
		if shared == nil {
			// Lose this participant after confirmation. Its old selection and intent
			// survive independently of the other participant's decision.
			require.NoError(t, proc.process.Kill())
			require.Error(t, <-proc.exit)
			proc = nil
		}
	}
	observe := func(base uint64) func(*authority.IssuerPlanView) {
		if !mode.observe {
			return nil
		}
		a := issuerFileAdminClient(t, f, subject, old.issuer)
		b := issuerFileAdminClient(t, f, subject, old.issuer)
		b.client.Client.Transport = peerNative.http.Transport
		left := observeCurrent(t, a, base, "A", &start)
		right := observeCurrent(t, b, base, "B", &start)
		return func(v *authority.IssuerPlanView) {
			left(v)
			right(v)
		}
	}
	observedMove := observe(v.Base)
	start = time.Now()
	if run != nil {
		run("apply", "--plan=E2", "--approve="+v.Fingerprint)
	} else {
		loss.armed.Store(true)
		_, err = admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
		var unknown *IssuerAdminOutcomeUnknownError
		require.ErrorAs(t, err, &unknown)
		require.EqualValues(t, http.StatusOK, loss.status.Load())
	}
	measure("apply")
	result, err := admin.GetIssuerPlanWithContext(ctx, v.Name)
	require.NoError(t, err)
	require.Equal(t, v.Base+1, result.Revision)
	require.True(t, result.Adopted)
	if observedMove != nil {
		observedMove(result)
	}
	assertActiveCheckpoint(t, f.filename, result)
	firstWitness, err := os.ReadFile(f.filename)
	require.NoError(t, err)
	require.NotEmpty(t, result.Decision)
	require.NotEqual(t, result.Fingerprint, result.Decision)
	require.NotEqual(t, result.Decision, result.Candidate)
	replay, err := admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
	require.NoError(t, err)
	require.Equal(t, result, replay)
	if run != nil {
		var shown authority.IssuerPlanView
		require.NoError(t, json.Unmarshal(run("show", "--plan=E2"), &shown))
		require.Equal(t, result, &shown)
	}
	if sql != nil {
		require.Equal(t, f.doc.ReplicaID.String(), result.LocalReplica)
	}
	if withPeer {
		if mode.onlyARequired {
			// B did not stage the new selection. It must not serve the old
			// one or fabricate local readiness from another replica's vote.
			peerNative.issue(t, "not-staged.example", false, v.ID, http.StatusServiceUnavailable)
			proc.stop(t)
			proc = nil
		}
		if shared == nil || mode.onlyARequired {
			proc = startIssuerProcess(t, peerInput)
		}
		start = time.Now()
		peerNative.issue(t, "adopted.example", false, v.ID, http.StatusCreated)
		measure("peer_issue_after")
		assertActiveCheckpoint(t, peerInput.RuntimeFile, result)
		if shared != nil {
			// The issuer authorizes P-384, but the provisioner restricts both processes to P-256.
			for _, client := range []transitionClient{native, peerNative} {
				key, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				require.NoError(t, e)
				client.issueWithKey(t, "restricted.example", key, v.ID, http.StatusForbidden)
			}
		}
		other, e := peer.GetIssuerPlanWithContext(ctx, v.Name)
		require.NoError(t, e)
		require.True(t, other.Adopted)
		require.Equal(t, result.Candidate, other.Candidate)
		require.Equal(t, append([]uuid.UUID{f.doc.ReplicaID}, requiredPeers...), result.Required.Members)
	}
	start = time.Now()
	next := native.issue(t, "after.example", false, v.ID, http.StatusCreated)
	measure("issue_after")
	require.Equal(t, leaf, next.issuer.Raw)
	require.NoError(t, next.cert.CheckSignatureFrom(next.issuer))
	require.NoError(t, next.issuer.CheckSignatureFrom(parent))
	require.NoError(t, parent.CheckSignatureFrom(parent))
	if pq {
		require.NotEqual(t, old.issuer.PublicKeyAlgorithm, next.issuer.PublicKeyAlgorithm)
	}
	require.Equal(t, result.Authority, owned.store.AuthorityID())
	if mode.coverage {
		// The default population now uses E2. Devices still have an E1
		// policy only, even though both issuers support the same signature.
		leaf1 := native.issue(t, "device.example", false, f.generation, http.StatusCreated)
		require.Equal(t, old.issuer.Raw, leaf1.issuer.Raw)
		rejected := authority.IssuerPlanRequest{Name: "devices-to-E2", Action: "move", Provisioner: req.Provisioner, Population: "devices", From: req.From, To: req.Subject}
		wire.call(t, "POST", path, rejected, http.StatusConflict)
		_, err = owned.store.LookupPlan(rejected.Name)
		require.ErrorIs(t, err, registry.ErrMissing)
		assertActiveCheckpoint(t, f.filename, result)
		native.issue(t, "device.example", false, f.generation, http.StatusCreated)
		for i, pair := range [][2]string{{v.ID.String(), f.generation.String()}, {req.From, req.Subject}} {
			req2 := authority.IssuerPlanRequest{Name: fmt.Sprintf("covered-%d", i), Action: "move", Provisioner: req.Provisioner, Population: "all", From: pair[0], To: pair[1]}
			draft, e := admin.CreateIssuerPlanWithContext(ctx, req2)
			require.NoError(t, e)
			committed, e := admin.ApplyIssuerPlanWithContext(ctx, draft.ID, authority.IssuerPlanApproval{Name: draft.Name, Version: draft.Version, Fingerprint: draft.Fingerprint})
			require.NoError(t, e)
			require.True(t, committed.Adopted)
			target := []uuid.UUID{f.generation, v.ID}[i]
			got := native.issue(t, "after.example", false, target, http.StatusCreated)
			require.Equal(t, [][]byte{old.issuer.Raw, next.issuer.Raw}[i], got.issuer.Raw)
		}
		return
	}
	if mode.onlyARequired {
		proc.stop(t)
		proc = nil
		peer = nil
		assertActiveCheckpoint(t, peerInput.RuntimeFile, result)
	}
	if mode.retire {
		initialList := native.readList(t, transitionIssuer{url: "http://" + f.cfg.InsecureAddress + "/crl/first", cert: old.issuer})
		rejectDirectRetirement(t, admin, old, req.From, result, initialList)
	}
	var lastDecision *authority.IssuerPlanView
	for _, action := range []string{"restrict", "revocation-only"} {
		lifecycle := authority.IssuerPlanRequest{Name: "old-" + action, Action: action, From: req.From}
		if action == "restrict" {
			lifecycle.Retain = "none"
		}
		initiator := admin
		if peer != nil {
			initiator = peer
		}
		if binary == "" {
			reserved = reserveGuidedInput(t, owned, instance, f.generation, lifecycle)
			observed, e := admin.GetIssuerPlanWithContext(ctx, lifecycle.Name)
			require.NoError(t, e)
			require.Equal(t, "reserved", observed.State)
			require.Equal(t, reserved, observed.ID)
		}
		review, e := initiator.CreateIssuerPlanWithContext(ctx, lifecycle)
		require.NoError(t, e, action)
		if binary == "" {
			require.Equal(t, reserved, review.ID)
			require.Equal(t, uint64(1), review.Version)
		}
		consent := authority.IssuerPlanApproval{Name: review.Name, Version: review.Version, Fingerprint: review.Fingerprint}
		if peer != nil {
			waiting, e := admin.ApplyIssuerPlanWithContext(ctx, review.ID, consent)
			require.NoError(t, e)
			require.Equal(t, "waiting-replicas", waiting.State)
		}
		observedChange := observe(review.Base)
		start = time.Now()
		var committed *authority.IssuerPlanView
		point := cut
		if action == "revocation-only" {
			point = ""
			if cut == "reference-written" {
				point = "checkpoint-written"
			}
		}
		if point != "" {
			committed = interruptGuidedActivation(t, point, &proc, peerInput, admin, initiator, review, consent)
		} else {
			committed, e = initiator.ApplyIssuerPlanWithContext(ctx, review.ID, consent)
		}
		measure("apply_" + action)
		require.NoError(t, e, action)
		require.True(t, committed.Adopted)
		if observedChange != nil {
			observedChange(committed)
		}
		lastDecision = committed
		if peer != nil {
			native.issue(t, action+".example", false, v.ID, http.StatusCreated)
		}
	}
	if mode.onlyARequired {
		require.Equal(t, result.Revision+2, lastDecision.Revision)
		assertActiveCheckpoint(t, peerInput.RuntimeFile, result)
		proc = startIssuerProcess(t, peerInput)
		peerNative.issue(t, "caught-up.example", false, v.ID, http.StatusCreated)
		assertActiveCheckpoint(t, peerInput.RuntimeFile, lastDecision)
		t.Logf("offline replica caught up from %d to %d", result.Revision, lastDecision.Revision)
	}
	start = time.Now()
	native.revoke(t, old)
	measure("revoke")
	_, e = admin.CreateIssuerPlanWithContext(ctx, authority.IssuerPlanRequest{Name: "unsafe-retirement", Action: "retire", From: req.From})
	require.Error(t, e)
	past, e := admin.GetIssuerPlanWithContext(ctx, v.Name)
	require.NoError(t, e)
	require.Equal(t, result.Candidate, past.Candidate)
	require.Equal(t, result.Revision, past.Revision)
	if mode.observe {
		for _, replica := range []*AdminClient{admin, peer} {
			receipt, err := replica.GetIssuerPlanWithContext(ctx, v.Name)
			require.NoError(t, err)
			require.Equal(t, result.Decision, receipt.Decision)
			require.Equal(t, result.Revision, receipt.Revision)
		}
		assertActiveCheckpoint(t, f.filename, lastDecision)
		assertActiveCheckpoint(t, peerInput.RuntimeFile, lastDecision)
	}
	if mode.retire {
		checkGuidedRetirement(t, f, instance, owned, admin, native, old, req.From, run)
	}
	native.issue(t, "latest.example", false, v.ID, http.StatusCreated)
	if proc != nil {
		proc.stop(t)
		proc = nil
	}
	latest := retainReference(t, f.filename)
	if !t.Run("restart", func(t *testing.T) {
		verifyGuidedRestart(t, f, instance, owned, result, approval, admin, firstWitness, mode.retire)
	}) {
		return
	}
	if restore != nil {
		t.Run("rollback", func(t *testing.T) { verifyGuidedRollback(t, restore, *peerInput.Config, peerInput, older, latest) })
	}
}
