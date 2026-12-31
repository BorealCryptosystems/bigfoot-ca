// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

func TestIssuerGuidedSDK(t *testing.T) { exerciseGuidedIssuer(t, "", registry.Bolt, false, nil) }

func TestIssuerGuidedCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("CLI binary required")
	}
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) { exerciseGuidedIssuer(t, binary, engine, true, nil) })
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

func guidedInitial(t *testing.T, engine registry.Engine, sql *testutil.SQLBackend, peers ...uuid.UUID) issuerFileFixture {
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
	b := bootstrapSetupWithKey(t, doc, manifest, spki, true)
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
	ctx := t.Context()
	dir, err := os.MkdirTemp("", "guided")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	var peers []uuid.UUID
	if sql != nil {
		peers = []uuid.UUID{uuid.New()}
	}
	f := guidedInitial(t, engine, sql, peers...)
	var restore func(*testing.T)
	var older []byte
	var peerDB *db.Config
	if sql != nil {
		peerDB = provisionGuidedPeer(t, f.cfg.DB)
		restore = captureGuidedRegistry(t, f.doc)
	}
	socket := filepath.Join(dir, "sock")
	f.doc.OperatorSocket = socket
	maintenancetest.PrivateDirectory(t, filepath.Dir(f.filename))
	var token *IssuerTokenKey
	publicToken := filepath.Join(dir, "token.pub")
	if !pq && binary != "" {
		signer, _, selection, manager, release := issuerTokenTestKey(t)
		token = selection
		f.doc.TokenManagers = []IssuerTokenManager{*manager}
		_, e := pemutil.Serialize(signer.Public(), pemutil.ToFile(publicToken, 0600))
		release()
		require.NoError(t, e)
	}
	g := &f.doc.Administration[0]
	g.PreparePlan, g.LoadPlan, g.PublishPlan, g.Validate, g.Activate, g.Restrict, g.Retire = true, true, true, true, true, true, true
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
	old := native.issue(t, "before.example", false, f.generation, http.StatusCreated)
	actor := issuerAPIClient{http: native.http, base: "https://" + f.cfg.Address, credentials: issuerFileAdminClient(t, f, "operator", old.issuer), root: f.cfg.ServiceTLS.Root, binary: binary}
	admin := actor.credentials
	var peer *AdminClient
	var peerNative transitionClient
	var peerSocket string
	var peerInput issuerProcessInput
	var proc *issuerProcess
	if sql != nil {
		other := *f.cfg
		other.DB = peerDB
		other.Address = secondaryAddress(t, f.cfg.Address)
		other.InsecureAddress = secondaryAddress(t, f.cfg.InsecureAddress)
		copy := secondReplicaFiles(t, f.doc, decision.Algorithm{Name: "ECDSA", Curve: "P-256"})
		copy.ReplicaID = peers[0]
		peerSocket = filepath.Join(dir, "second")
		copy.OperatorSocket = peerSocket
		peerInput = issuerProcessInput{Config: &other, Service: copy, Engine: sql.Name, RuntimeFile: filepath.Join(t.TempDir(), "runtime.json")}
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
		peer = issuerFileAdminClient(t, f, "operator", old.issuer)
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
			run("declare", "--socket="+peerSocket, "--alias=R2", "--anchor-file="+otherRoot, "--fingerprint="+digest)
			run("declare", "--socket="+peerSocket, "--alias=key2", "--store=file", "--key="+otherKey, "--password-file="+otherFactor, "--public-key="+otherPublic)
		}
	} else {
		_, err = DeclareIssuerLocal(ctx, socket, IssuerLocalDeclaration{Alias: "R2", AnchorFile: anchor, Fingerprint: digest})
		require.NoError(t, err)
		_, err = DeclareIssuerLocal(ctx, socket, IssuerLocalDeclaration{Alias: "key2", Generate: algorithm, Source: &IssuerSourceFile{Software: &IssuerFileKey{Reference: soft, PasswordFile: pass}}})
		require.NoError(t, err)
	}
	dp := "http://" + f.cfg.InsecureAddress + "/crl/second"
	req := authority.IssuerPlanRequest{Name: "E2", Action: "move", Provisioner: "witness", From: old.issuer.Subject.CommonName, Root: "R2", KeyAlias: "key2", KeyType: algorithm, Subject: "E2", DistributionPoint: dp, ParentMaxAge: 3600}
	if sql == nil && !pq {
		other := wire
		other.credentials = issuerFileAdminClient(t, f, "observer", old.issuer)
		other.call(t, "POST", path, req, http.StatusForbidden)
		other.credentials = nil
		other.call(t, "POST", path, req, http.StatusUnauthorized)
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
	if binary == "" {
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
	v := new(authority.IssuerPlanView)
	if run != nil {
		require.NoError(t, json.Unmarshal(run("plan", "--name=E2", "--action=move", "--provisioner=witness", "--from="+req.From, "--subject=E2", "--anchor-name=R2", "--key-alias=key2", "--key-type="+algorithm, "--parent-max-age=3600", "--distribution-point="+dp), v))
	} else {
		v, err = admin.CreateIssuerPlanWithContext(ctx, req)
		require.NoError(t, err)
	}
	if binary == "" {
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
	_, err = admin.ImportIssuerPlanWithContext(ctx, v.ID, in)
	require.Error(t, err)
	in.Chain[1] = leaf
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
	if peer != nil {
		waiting, e := peer.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
		require.NoError(t, e)
		require.Equal(t, "waiting-replicas", waiting.State)
		require.Zero(t, waiting.Revision)
		require.Equal(t, v.Fingerprint, waiting.Fingerprint)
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
		// Lose this participant after confirmation. Its old selection and intent
		// survive independently of the other participant's decision.
		require.NoError(t, proc.process.Kill())
		require.Error(t, <-proc.exit)
		proc = nil
	}
	if run != nil {
		run("apply", "--plan=E2", "--approve="+v.Fingerprint)
	} else {
		loss.armed.Store(true)
		_, err = admin.ApplyIssuerPlanWithContext(ctx, v.ID, approval)
		var unknown *IssuerAdminOutcomeUnknownError
		require.ErrorAs(t, err, &unknown)
		require.EqualValues(t, http.StatusOK, loss.status.Load())
	}
	result, err := admin.GetIssuerPlanWithContext(ctx, v.Name)
	require.NoError(t, err)
	require.Equal(t, v.Base+1, result.Revision)
	require.True(t, result.Adopted)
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
		proc = startIssuerProcess(t, peerInput)
		assertActiveCheckpoint(t, peerInput.RuntimeFile, result)
		peerNative.issue(t, "adopted.example", false, v.ID, http.StatusCreated)
		other, e := peer.GetIssuerPlanWithContext(ctx, v.Name)
		require.NoError(t, e)
		require.True(t, other.Adopted)
		require.Equal(t, result.Candidate, other.Candidate)
		require.Equal(t, append([]uuid.UUID{f.doc.ReplicaID}, peers...), result.Required.Members)
	}
	next := native.issue(t, "after.example", false, v.ID, http.StatusCreated)
	require.Equal(t, leaf, next.issuer.Raw)
	require.NoError(t, next.cert.CheckSignatureFrom(next.issuer))
	require.NoError(t, next.issuer.CheckSignatureFrom(parent))
	require.NoError(t, parent.CheckSignatureFrom(parent))
	if pq {
		require.NotEqual(t, old.issuer.PublicKeyAlgorithm, next.issuer.PublicKeyAlgorithm)
	}
	require.Equal(t, result.Authority, owned.store.AuthorityID())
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
		committed, e := initiator.ApplyIssuerPlanWithContext(ctx, review.ID, consent)
		require.NoError(t, e, action)
		require.True(t, committed.Adopted)
		if peer != nil {
			native.issue(t, action+".example", false, v.ID, http.StatusCreated)
		}
	}
	native.revoke(t, old)
	_, e = admin.CreateIssuerPlanWithContext(ctx, authority.IssuerPlanRequest{Name: "unsafe-retirement", Action: "retire", From: req.From})
	require.Error(t, e)
	past, e := admin.GetIssuerPlanWithContext(ctx, v.Name)
	require.NoError(t, e)
	require.Equal(t, result.Candidate, past.Candidate)
	require.Equal(t, result.Revision, past.Revision)
	native.issue(t, "latest.example", false, v.ID, http.StatusCreated)
	if proc != nil {
		proc.stop(t)
		proc = nil
	}
	latest := retainReference(t, f.filename)
	if !t.Run("restart", func(t *testing.T) { verifyGuidedRestart(t, f, instance, owned, result, approval, admin, firstWitness) }) {
		return
	}
	if restore != nil {
		t.Run("rollback", func(t *testing.T) { verifyGuidedRollback(t, restore, *peerInput.Config, peerInput, older, latest) })
	}
}
