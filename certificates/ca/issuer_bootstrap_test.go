// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type bootstrapFixture struct {
	cfg        *config.Config
	doc        IssuerBootstrapFile
	file       string
	scope      registry.Digest
	listeners  []net.Listener
	signer     gojose.Signer
	generation uuid.UUID
}

func bootstrapSetup(t *testing.T, engine registry.Engine, mode string) bootstrapFixture {
	t.Helper()
	doc, manifest, public := issuerInitializationFixture(t, engine, mode)
	return bootstrapSetupWithKey(t, doc, manifest, public)
}

func bootstrapSetupWithKey(t *testing.T, doc IssuerInitializationFile, manifest string, public []byte) bootstrapFixture {
	return bootstrapWithAdministration(t, doc, manifest, public, false, nil)
}

func bootstrapWithAdministration(t *testing.T, doc IssuerInitializationFile, manifest string, public []byte, administration bool, shared *testutil.SQLBackend, additional ...string) bootstrapFixture {
	t.Helper()
	writeIssuerInitialization(t, manifest, doc)
	home := filepath.Join(t.TempDir(), "registry")
	initialized, err := InitializeIssuerRegistry(t.Context(), home, manifest)
	require.NoError(t, err)
	request, err := x509.ParseCertificateRequest(initialized.CSR)
	require.NoError(t, err)
	root, child, parentCRL := signInitialRequestWithStatus(t, request)
	s, err := openIssuerRegistry(home, initialized.Configuration, doc.RegistryDatabase)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = s.Close()
		if doc.RegistryDatabase != nil {
			db, err := openIssuerDatabase(doc.Engine, doc.RegistryDatabase, true)
			require.NoError(t, err)
			require.NoError(t, db.DeleteTable([]byte("bigfoot_registry_"+strings.ReplaceAll(initialized.Configuration.Site.Domain.String(), "-", ""))))
			require.NoError(t, db.Close())
		}
	})
	anchor := sha256.Sum256(root)
	require.NoError(t, s.PinAnchor(root, anchor, time.Now()))
	path, err := s.RegisterPath(initialized.Generation, initialized.Configuration.Site.KeyPlan, anchor, [][]byte{child}, time.Now())
	require.NoError(t, err)
	require.NoError(t, s.RecordParent(path, parentCRL, time.Now(), 0))
	cfg := budgetAuthorityConfig(t)
	native, lists := budgetListener(t), budgetListener(t)
	cfg.Address, cfg.InsecureAddress = native.Addr().String(), lists.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: 10 * time.Minute}}
	signer := transitionSigner(t, cfg)
	prov := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.JWK)
	prov.ID = ""
	var grants []authority.IssuerAdminGrant
	if shared != nil {
		prov.SignaturePolicy.AllowedECDSACurves = []string{"P-256"}
	}
	if administration {
		prov, grants = initializeIssuerFileAdministration(t, cfg, s, shared, additional...)
	}
	ref, err := s.RegisterCRLScope(registry.CRLScope{Owner: path, IDP: "http://" + cfg.InsecureAddress + "/crl/first"})
	require.NoError(t, err)
	_, alg, err := decision.ParseSigningKey(public)
	require.NoError(t, err)
	spec := registry.RevisionSpec{
		Issuers:  []registry.IssuerSpec{{Path: path, KeyRef: initialized.Configuration.Site.KeyPlan, Profile: alg, State: decision.Active, CRLScope: ref}},
		Bindings: []registry.IssuerBinding{{Protocol: registry.Native, Provisioner: prov.GetID(), Allowed: []uuid.UUID{path.Generation}, Default: path.Generation}},
	}
	rules := listenerRules(spec.Issuers)
	rules.LifetimeSeconds = 600
	extended, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	rules.Certificates = []decision.Policy{{Scope: decision.Scope{Generation: path.Generation, Protocol: decision.Native, Provisioner: prov.GetID(), Population: "all", Signer: alg,
		Subject: decision.Profile{Algorithm: decision.Algorithm{Name: "ECDSA", Curve: "P-256"}, Usage: x509.KeyUsageDigitalSignature, Extended: extended}}, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted}}
	if shared != nil {
		other := rules.Certificates[0]
		other.Scope.Subject.Algorithm = decision.Algorithm{Name: "ECDSA", Curve: "P-384"}
		rules.Certificates = append(rules.Certificates, other)
	}
	rules.Revocation = []authority.RevocationGrant{{Token: true, Policy: decision.Policy{Scope: rules.Certificates[0].Scope, Global: decision.Rights{Revoke: decision.Allow}}}}
	if shared != nil {
		other := rules.Revocation[0]
		other.Policy.Scope = rules.Certificates[1].Scope
		rules.Revocation = append(rules.Revocation, other)
	}
	head, err := s.CurrentRevision()
	require.NoError(t, err)
	cfg = managedStartupConfiguration(t, cfg, s, spec)
	require.NoError(t, s.Close())
	doc.Source.KeyRef = hex.EncodeToString(initialized.Configuration.Site.KeyPlan[:])
	bootstrap := IssuerBootstrapFile{
		Service: IssuerServiceFile{Administration: grants, TokenManagers: doc.TokenManagers, RegistryDatabase: doc.RegistryDatabase, RegistryDirectory: home, RegistryConfiguration: initialized.Configuration, Revision: head,
			AdmissionWaitSeconds: 300, AdmissionCapacity: 32, Sources: []IssuerSourceFile{doc.Source}, OtherRoles: [][]byte{}},
		Approval: sha256.Sum256([]byte(uuid.NewString())), Policies: rules,
	}
	filename := filepath.Join(t.TempDir(), "bootstrap.json")
	writeBootstrap(t, filename, bootstrap)
	return bootstrapFixture{cfg: cfg, doc: bootstrap, file: filename, scope: ref, listeners: []net.Listener{native, lists}, signer: signer, generation: path.Generation}
}

func writeBootstrap(t *testing.T, file string, doc IssuerBootstrapFile) {
	t.Helper()
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file, raw, 0600))
}

func (f bootstrapFixture) state(t *testing.T) (registry.Revision, registry.CRLStatus) {
	t.Helper()
	s, err := openIssuerRegistry(f.doc.Service.RegistryDirectory, f.doc.Service.RegistryConfiguration, f.doc.Service.RegistryDatabase)
	require.NoError(t, err)
	head, err := s.CurrentRevision()
	require.NoError(t, err)
	status, err := s.CRLStatus(f.scope)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	return head, status
}

func (f bootstrapFixture) serve(t *testing.T, service IssuerServiceFile) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "runtime.json")
	writeIssuerDocument(t, file, service)
	owned, err := LoadIssuerService(t.Context(), f.cfg, file)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owned.Close()) })
	instance, err := New(f.cfg, WithQuiet(true), WithLocalStoreInitialization(!isSQLAuthorityStore(f.cfg.DB)), WithIssuerService(owned.Service()))
	require.NoError(t, err)
	root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, f.listeners[0])
	roots.AddCert(root)
	serveBudgetListener(t, instance, instance.insecureSrv, f.listeners[1])
	client := newTransitionClient(t, f.cfg, roots, f.signer)
	leaf := client.issue(t, "bootstrap.example", false, f.generation, http.StatusCreated)
	require.NoError(t, composite.CheckMixedIssuer(leaf.cert.Raw, leaf.issuer.Raw,
		composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}))
	client.issue(t, "denied.example", true, f.generation, http.StatusForbidden)
	require.NoError(t, instance.Stop())
	require.NoError(t, owned.Close())
	reopened, err := LoadIssuerService(t.Context(), f.cfg, file)
	require.NoError(t, err)
	current, err := reopened.Service().Runtime().Current()
	require.NoError(t, err)
	require.Equal(t, service.Revision, current.Revision)
	require.NoError(t, reopened.Close())
}

func TestIssuerBootstrap(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(string(engine)+"/"+mode, func(t *testing.T) {
				f := bootstrapSetup(t, engine, mode)
				candidate, err := PrepareInitialIssuerRevision(t.Context(), f.cfg, f.file)
				require.NoError(t, err)
				head, status := f.state(t)
				require.Equal(t, f.doc.Service.Revision, head)
				require.Empty(t, status.Reserved)
				result, err := ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, candidate)
				require.Error(t, err, "missing CRL must not be published implicitly")
				require.Nil(t, result)
				require.NoError(t, PublishInitialIssuerCRL(t.Context(), f.cfg, f.file, candidate, f.scope))
				head, status = f.state(t)
				require.Equal(t, f.doc.Service.Revision, head)
				require.Equal(t, "1", status.Published.Number)
				require.ErrorIs(t, PublishInitialIssuerCRL(t.Context(), f.cfg, f.file, candidate, f.scope), registry.ErrConflict)
				result, err = ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, candidate)
				require.NoError(t, err)
				require.Equal(t, candidate, result.Revision.Candidate)
				require.Equal(t, head.Number+1, result.Revision.Number)
				_, err = ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, candidate)
				require.ErrorIs(t, err, registry.ErrConflict)
				f.serve(t, *result)
			})
		}
	}
}

func TestIssuerBootstrapRefusals(t *testing.T) {
	f := bootstrapSetup(t, registry.Bolt, "local")
	candidate, err := PrepareInitialIssuerRevision(t.Context(), f.cfg, f.file)
	require.NoError(t, err)
	for _, name := range []string{"approval", "policy", "base", "roles", "key", "directory", "unknown", "duplicate", "canceled", "nil", "candidate", "scope", "listener", "pending", "local-replicas"} {
		t.Run(name, func(t *testing.T) {
			var doc IssuerBootstrapFile
			raw, err := json.Marshal(f.doc)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &doc))
			ctx := t.Context()
			cfg := *f.cfg
			ref, scope := candidate, f.scope
			switch name {
			case "approval":
				doc.Approval[0] ^= 1
			case "policy":
				doc.Policies.LifetimeSeconds++
			case "base":
				doc.Service.Revision.Number++
			case "roles":
				doc.Service.OtherRoles = nil
			case "key":
				doc.Service.Sources[0].KeyRef = hex.EncodeToString(make([]byte, 32))
			case "directory":
				doc.Service.RegistryDirectory = "relative"
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil":
				ctx = nil
			case "candidate":
				ref[0] ^= 1
			case "scope":
				scope[0] ^= 1
			case "listener":
				cfg.InsecureAddress = ""
			case "local-replicas":
				doc.Replicas = &registry.ReplicaRequirement{Members: []uuid.UUID{uuid.New()}, MaxAgeSeconds: 60}
				file := filepath.Join(t.TempDir(), "local.json")
				writeBootstrap(t, file, doc)
				_, err = PrepareInitialIssuerRevision(ctx, &cfg, file)
				require.ErrorIs(t, err, ErrIssuerServiceFile)
				return
			case "pending":
				doc.Service.PendingRevision = &IssuerPendingRevisionFile{}
			}
			file := filepath.Join(t.TempDir(), "changed.json")
			writeBootstrap(t, file, doc)
			if name == "unknown" || name == "duplicate" {
				raw, err = os.ReadFile(file)
				require.NoError(t, err)
				field := `,"unknown":true}`
				if name == "duplicate" {
					field = `,"approval":null}`
				}
				require.NoError(t, os.WriteFile(file, append(raw[:len(raw)-1], []byte(field)...), 0600))
			}
			require.Error(t, PublishInitialIssuerCRL(ctx, &cfg, file, ref, scope))
			head, status := f.state(t)
			require.Equal(t, f.doc.Service.Revision, head)
			require.Empty(t, status.Reserved)
		})
	}
}

func TestIssuerBootstrapCommands(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN for real bootstrap commands")
	}
	for _, mode := range []string{"local", "softkms"} {
		t.Run(mode, func(t *testing.T) {
			f := bootstrapSetup(t, registry.Bolt, mode)
			configFile := filepath.Join(t.TempDir(), "ca.json")
			require.NoError(t, f.cfg.Save(configFile))
			run := func(operation string, extra ...string) ([]byte, error) {
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
				defer cancel()
				args := []string{"ca", "issuer", operation, f.file, "--offline", "--ca-config", configFile, "--json"}
				return exec.CommandContext(ctx, binary, append(args, extra...)...).CombinedOutput()
			}
			out, err := run("prepare-first")
			require.NoError(t, err, "%s", out)
			var prepared struct {
				Candidate string `json:"candidate"`
			}
			require.NoError(t, json.Unmarshal(out, &prepared))
			out, err = run("activate-first", "--candidate", prepared.Candidate)
			require.Error(t, err, "%s", out)
			out, err = run("publish-first-crl", "--candidate", prepared.Candidate, "--scope", hex.EncodeToString(f.scope[:]))
			require.NoError(t, err, "%s", out)
			out, err = run("activate-first", "--candidate", prepared.Candidate)
			require.NoError(t, err, "%s", out)
			var service IssuerServiceFile
			require.NoError(t, json.Unmarshal(out, &service))
			f.serve(t, service)
		})
	}
}

func TestIssuerBootstrapProfiles(t *testing.T) {
	for _, profile := range []string{"ML-DSA-65", "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f", "ML-DSA-44-Ed25519"} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				doc, manifest, public, _ := issuerInitializationProfile(t, profile, mode)
				f := bootstrapSetupWithKey(t, doc, manifest, public)
				candidate, err := PrepareInitialIssuerRevision(t.Context(), f.cfg, f.file)
				require.NoError(t, err)
				require.NoError(t, PublishInitialIssuerCRL(t.Context(), f.cfg, f.file, candidate, f.scope))
				result, err := ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, candidate)
				require.NoError(t, err)
				f.serve(t, *result)
			})
		}
	}
}

type bootstrapOutputFailure struct{}

func (bootstrapOutputFailure) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestIssuerBootstrapLostOutput(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN for the output-failure test")
	}
	f := bootstrapSetup(t, registry.Bolt, "local")
	candidate, err := PrepareInitialIssuerRevision(t.Context(), f.cfg, f.file)
	require.NoError(t, err)
	require.NoError(t, PublishInitialIssuerCRL(t.Context(), f.cfg, f.file, candidate, f.scope))
	file := filepath.Join(t.TempDir(), "ca.json")
	require.NoError(t, f.cfg.Save(file))
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "ca", "issuer", "activate-first", f.file, "--offline", "--ca-config", file, "--candidate", hex.EncodeToString(candidate[:]), "--json")
	cmd.Stdout = bootstrapOutputFailure{}
	require.ErrorIs(t, cmd.Run(), io.ErrClosedPipe)
	head, status := f.state(t)
	expected := f.doc.Service.Revision
	expected.Number++
	expected.Candidate = candidate
	require.Equal(t, expected, head)
	require.Equal(t, "1", status.Published.Number)
	_, err = ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, candidate)
	require.ErrorIs(t, err, registry.ErrConflict)
	// Reconstruct only the independently known approved transition, not an
	// arbitrary current head read from the store.
	service := f.doc.Service
	service.Revision = expected
	f.serve(t, service)
}
