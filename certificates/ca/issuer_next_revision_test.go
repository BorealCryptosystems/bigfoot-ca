// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuerNextRevisionSDK(t *testing.T) {
	exerciseNextIssuerRevision(t, "")
}

func TestIssuerNextRevisionCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseNextIssuerRevision(t, binary)
}

func TestIssuerNextRevisionRefusals(t *testing.T) {
	f := preparedIssuerFixture(t)
	_, err := PrepareNextIssuerRevision(t.Context(), f.cfg, f.cfg, f.filename, f.manifest)
	require.Error(t, err, "preparation must not implicitly withdraw an existing pending candidate")
	writeIssuerDocument(t, f.filename, f.doc)
	for _, name := range []string{"nil-context", "canceled", "nil-next", "settings", "manifest", "missing-candidate", "zero-candidate", "zero-scope"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			next := *f.cfg
			selected := &next
			manifest := f.manifest
			candidate, scope := f.candidate, f.scope
			switch name {
			case "nil-context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-next":
				selected = nil
			case "settings":
				next.Address = "127.0.0.1:12345"
			case "manifest":
				manifest = filepath.Join(t.TempDir(), "missing.json")
			case "missing-candidate":
				candidate[0] ^= 1
			case "zero-candidate":
				candidate = registry.Digest{}
			case "zero-scope":
				scope = registry.Digest{}
			}
			if name != "missing-candidate" && name != "zero-candidate" && name != "zero-scope" {
				_, err := PrepareNextIssuerRevision(ctx, f.cfg, selected, f.filename, manifest)
				require.Error(t, err)
			}
			require.Error(t, PublishNextIssuerCRL(ctx, f.cfg, selected, f.filename, manifest, candidate, scope))
			store, err := registry.Open(f.doc.RegistryDirectory, f.doc.RegistryConfiguration)
			require.NoError(t, err)
			head, err := store.CurrentRevision()
			require.NoError(t, err)
			require.Equal(t, f.doc.Revision, head)
			publication, err := store.CRLStatus(f.scope)
			require.NoError(t, err)
			require.Equal(t, f.publication, publication)
			require.NoError(t, store.Close())
		})
	}
}

func exerciseNextIssuerRevision(t *testing.T, binary string) {
	t.Helper()
	f := preparedIssuerFixture(t)
	writeIssuerDocument(t, f.filename, f.doc)
	store, err := registry.Open(f.doc.RegistryDirectory, f.doc.RegistryConfiguration)
	require.NoError(t, err)
	storeOpen := true
	t.Cleanup(func() {
		if storeOpen {
			require.NoError(t, store.Close())
		}
	})
	active, err := store.LoadProposal(f.doc.Revision.Candidate)
	require.NoError(t, err)
	spec := active.Spec
	material, _, _ := issuerInitializationFixture(t, registry.Bolt, "local")
	material.Subject.CommonName = "Next subordinate issuer"
	enrollment := enrollmentFromInitialization(material)
	enrollmentFile := filepath.Join(t.TempDir(), "enrollment.json")
	writeEnrollment(t, enrollmentFile, enrollment)
	enrolled, err := CreateIssuerCSR(t.Context(), store, enrollmentFile)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(enrolled.CSR)
	require.NoError(t, err)
	root, child, parentCRL := signInitialRequestWithStatus(t, csr)
	anchor := sha256.Sum256(root)
	require.NoError(t, store.PinAnchor(root, anchor, time.Now()))
	path, err := store.RegisterPath(enrolled.Generation, enrolled.KeyRef, anchor, [][]byte{child}, time.Now())
	require.NoError(t, err)
	require.NoError(t, store.RecordParent(path, parentCRL, time.Now(), 0))
	_, algorithm, err := decision.ParseSigningKey(csr.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	scope, err := store.RegisterCRLScope(registry.CRLScope{
		Owner: path,
		IDP:   "http://" + f.cfg.InsecureAddress + "/crl/next",
	})
	require.NoError(t, err)
	spec.Issuers = append(spec.Issuers, registry.IssuerSpec{
		Path:     path,
		KeyRef:   enrolled.KeyRef,
		Profile:  algorithm,
		State:    decision.Active,
		CRLScope: scope,
	})
	spec.Bindings[0].Allowed = append(spec.Bindings[0].Allowed, path.Generation)
	spec.Bindings[0].Default = path.Generation
	var selection map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(startupSelectionDocument(t, f.cfg, store, spec), &selection))
	next := *f.cfg
	require.NoError(t, json.Unmarshal(selection["root"], &next.Root))
	next.Issuers = selection["issuers"]
	next.IssuerBindings = selection["issuerBindings"]
	raw, err := os.ReadFile(f.manifest)
	require.NoError(t, err)
	var doc IssuerBootstrapFile
	require.NoError(t, json.Unmarshal(raw, &doc))
	policies := listenerRules(spec.Issuers)
	policies.Certificates = doc.Policies.Certificates
	policies.Revocation = doc.Policies.Revocation
	nextPolicy := doc.Policies.Certificates[0]
	nextPolicy.Scope.Generation = path.Generation
	nextPolicy.Scope.Signer = algorithm
	nextPolicy.Provisioner.Issue = decision.Allow
	policies.Certificates = append(policies.Certificates, nextPolicy)
	policies.Revocation = append(policies.Revocation, authority.RevocationGrant{Token: true, Policy: decision.Policy{Scope: nextPolicy.Scope, Global: decision.Rights{Revoke: decision.Allow}}})
	policies.LifetimeSeconds = doc.Policies.LifetimeSeconds
	doc.Policies = policies
	doc.Approval = sha256.Sum256([]byte(uuid.NewString()))
	material.Source.KeyRef = hex.EncodeToString(enrolled.KeyRef[:])
	doc.Service.Sources = append(doc.Service.Sources, material.Source)
	require.NoError(t, store.Close())
	storeOpen = false
	writeBootstrap(t, f.manifest, doc)
	require.NoError(t, next.Save(f.configuration))
	activeFile := filepath.Join(t.TempDir(), "active-ca.json")
	require.NoError(t, f.cfg.Save(activeFile))
	run := func(operation string, extra ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		args := []string{
			"ca", "issuer", operation, f.manifest,
			"--offline", "--ca-config", f.configuration,
			"--active-config", activeFile, "--issuer-runtime", f.filename, "--json",
		}
		return exec.CommandContext(ctx, binary, append(args, extra...)...).CombinedOutput()
	}
	var candidate registry.Digest
	if binary == "" {
		candidate, err = PrepareNextIssuerRevision(t.Context(), f.cfg, &next, f.filename, f.manifest)
		require.NoError(t, err)
	} else {
		out, err := run("prepare-next")
		require.NoError(t, err, "%s", out)
		var result struct {
			Candidate string `json:"candidate"`
		}
		require.NoError(t, json.Unmarshal(out, &result))
		candidate, err = issuerDigest(result.Candidate)
		require.NoError(t, err)
	}
	require.NotEqual(t, registry.Digest{}, candidate)
	check := func(published bool) registry.CRLStatus {
		store, err := registry.Open(f.doc.RegistryDirectory, f.doc.RegistryConfiguration)
		require.NoError(t, err)
		head, err := store.CurrentRevision()
		require.NoError(t, err)
		require.Equal(t, f.doc.Revision, head, "local preparation/publication must not activate")
		status, err := store.CRLStatus(scope)
		require.NoError(t, err)
		if published {
			require.Equal(t, "1", status.Published.Number)
		} else {
			require.Empty(t, status.Reserved)
		}
		require.NoError(t, store.Close())
		return status
	}
	check(false)
	b, err := openNextIssuerRevision(t.Context(), f.cfg, &next, f.filename, f.manifest, candidate)
	require.NoError(t, err)
	b.permit.Action = authority.InspectRevision
	require.Error(t, b.owned.Service().Runtime().Validate(t.Context(), b.permit, b.candidate), "missing CRL must not be published implicitly")
	require.NoError(t, b.close())
	check(false)
	if binary == "" {
		require.NoError(t, PublishNextIssuerCRL(t.Context(), f.cfg, &next, f.filename, f.manifest, candidate, scope))
	} else {
		out, err := run("publish-next-crl", "--candidate", hex.EncodeToString(candidate[:]), "--scope", hex.EncodeToString(scope[:]))
		require.NoError(t, err, "%s", out)
	}
	publication := check(true)
	if binary == "" {
		require.ErrorIs(t, PublishNextIssuerCRL(t.Context(), f.cfg, &next, f.filename, f.manifest, candidate, scope), registry.ErrConflict)
	} else {
		_, err := run("publish-next-crl", "--candidate", hex.EncodeToString(candidate[:]), "--scope", hex.EncodeToString(scope[:]))
		require.Error(t, err)
	}
	require.Equal(t, publication, check(true), "a repeated explicit publication must not sign again")
	f.candidate, f.scope, f.publication = candidate, scope, publication
	f.nextIssuerDER = child
	f.writePending(t)
	exerciseLoadedPendingRevision(t, binary, f, &next)
}
