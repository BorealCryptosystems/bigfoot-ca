// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

type issuerFileFixture struct {
	cfg        *config.Config
	doc        IssuerServiceFile
	filename   string
	signer     gojose.Signer
	generation uuid.UUID
	listeners  []net.Listener
}

func issuerFileSetup(t *testing.T, software bool) issuerFileFixture {
	mode := "local"
	if software {
		mode = "softkms"
	}
	return issuerFileSetupMode(t, mode)
}

func issuerFileSetupMode(t *testing.T, mode string, administration ...bool) issuerFileFixture {
	t.Helper()
	cfg := budgetAuthorityConfig(t)
	native, public := budgetListener(t), budgetListener(t)
	cfg.Address, cfg.InsecureAddress = native.Addr().String(), public.Addr().String()
	signer := transitionSigner(t, cfg)
	prov := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.JWK)
	prov.ID = ""
	f := activateIssuerListenerProvider(t, cfg, "", "ECDSA", mode)
	var grants []authority.IssuerAdminGrant
	if len(administration) == 1 && administration[0] {
		prov, grants = initializeIssuerFileAdministration(t, cfg, f.store, nil)
	}
	proposal, err := f.store.LoadProposal(f.assignment.Revision.Candidate)
	require.NoError(t, err)
	spec := proposal.Spec
	spec.Bindings = []registry.IssuerBinding{{Protocol: registry.Native, Provisioner: prov.GetID(),
		Allowed: []uuid.UUID{f.assignment.Path.Generation}, Default: f.assignment.Path.Generation}}
	rules := listenerRules(spec.Issuers)
	extended, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	rules.Certificates = []decision.Policy{{
		Scope: decision.Scope{Generation: f.assignment.Path.Generation, Protocol: decision.Native, Provisioner: prov.GetID(),
			Population: "all", Signer: spec.Issuers[0].Profile,
			Subject: decision.Profile{Algorithm: spec.Issuers[0].Profile, Usage: x509.KeyUsageDigitalSignature, Extended: extended}},
		Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted,
	}}
	rules.Revocation = []authority.RevocationGrant{{Token: true, Policy: decision.Policy{Scope: rules.Certificates[0].Scope, Global: decision.Rights{Revoke: decision.Allow}}}}
	f.changeListener(t, spec, rules, []issuers.Source{f.source}, registry.Digest{})
	head, err := f.store.CurrentRevision()
	require.NoError(t, err)
	cfg = managedStartupConfiguration(t, cfg, f.store, spec)
	ref := f.source.Reference()
	entry := IssuerSourceFile{KeyRef: hex.EncodeToString(ref[:])}
	key := &IssuerFileKey{Reference: f.keyFile, PasswordFile: f.passwordFile}
	if mode == "softkms" {
		entry.Software = key
	} else if mode == "pkcs11" || mode == "pkcs11-portable" {
		if mode == "pkcs11-portable" {
			entry.LocalKeyRef = hex.EncodeToString(f.localTokenPin[:])
		}
		entry.Token = f.tokenKey
	} else {
		entry.Local = key
	}
	doc := IssuerServiceFile{
		RegistryDirectory: f.home, RegistryConfiguration: f.config, Revision: head,
		AdmissionWaitSeconds: 300, AdmissionCapacity: 32, Sources: []IssuerSourceFile{entry}, OtherRoles: [][]byte{},
		Administration: grants,
	}
	if f.tokenManager != nil {
		doc.TokenManagers = []IssuerTokenManager{*f.tokenManager}
	}
	require.NoError(t, f.service.Runtime().Close())
	require.NoError(t, f.store.Close())
	if f.closeProvider != nil {
		f.closeProvider()
	}
	filename := filepath.Join(t.TempDir(), "issuers.json")
	writeIssuerDocument(t, filename, doc)
	return issuerFileFixture{cfg: cfg, doc: doc, filename: filename, signer: signer,
		generation: f.assignment.Path.Generation, listeners: []net.Listener{native, public}}
}

func writeIssuerDocument(t *testing.T, filename string, doc IssuerServiceFile) {
	t.Helper()
	encoded, err := json.MarshalIndent(doc, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filename, encoded, 0600))
}

func TestIssuerServiceFiles(t *testing.T) {
	for _, software := range []bool{false, true} {
		name := "local"
		if software {
			name = "softkms"
		}
		t.Run(name, func(t *testing.T) {
			exerciseIssuerFiles(t, issuerFileSetup(t, software))
		})
	}
}

func exerciseIssuerFiles(t *testing.T, f issuerFileFixture) {
	t.Helper()
	owned, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owned.Close()) })
	instance, err := New(f.cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(owned.Service()))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, f.listeners[0])
	root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, err)
	roots.AddCert(root)
	serveBudgetListener(t, instance, instance.insecureSrv, f.listeners[1])
	client := newTransitionClient(t, f.cfg, roots, f.signer)
	leaf := client.issue(t, "configured.example", false, f.generation, http.StatusCreated)
	require.NoError(t, leaf.cert.CheckSignatureFrom(leaf.issuer))
	client.issue(t, "denied.example", true, f.generation, http.StatusForbidden)
	require.NoError(t, instance.Stop())
	require.NoError(t, owned.Close())
	reopened, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
	require.NoError(t, err)
	head, err := reopened.Service().Runtime().Current()
	require.NoError(t, err)
	require.Equal(t, f.doc.Revision, head.Revision)
	require.NoError(t, reopened.Close())
}

func TestIssuerServiceFileRefusals(t *testing.T) {
	f := issuerFileSetup(t, false)
	original, err := json.Marshal(f.doc)
	require.NoError(t, err)
	for _, name := range []string{"revision", "authority", "source", "provider", "missing-password", "wrong-password", "roles", "capacity", "wait", "duplicate", "case-duplicate", "unknown", "trailing"} {
		t.Run(name, func(t *testing.T) {
			var selected IssuerServiceFile
			require.NoError(t, json.Unmarshal(original, &selected))
			switch name {
			case "revision":
				selected.Revision.Number++
			case "authority":
				selected.RegistryConfiguration.Site.Authority = uuid.New()
			case "source":
				selected.Sources[0].KeyRef = hex.EncodeToString(bytes.Repeat([]byte{1}, 32))
			case "provider":
				selected.Sources[0].Software = selected.Sources[0].Local
			case "missing-password":
				selected.Sources[0].Local.PasswordFile = filepath.Join(t.TempDir(), "missing")
			case "wrong-password":
				path := filepath.Join(t.TempDir(), "incorrect")
				require.NoError(t, os.WriteFile(path, []byte(uuid.NewString()), 0600))
				selected.Sources[0].Local.PasswordFile = path
			case "roles":
				selected.OtherRoles = nil
			case "capacity":
				selected.AdmissionCapacity = registry.MaxPlanBindings + 1
			case "wait":
				selected.AdmissionWaitSeconds = 0
			}
			raw, err := json.Marshal(selected)
			require.NoError(t, err)
			switch name {
			case "duplicate":
				raw = bytes.Replace(raw, []byte(`"sources":`), []byte(`"sources":[],"sources":`), 1)
			case "case-duplicate":
				raw = bytes.Replace(raw, []byte(`"sources":`), []byte(`"Sources":[],"sources":`), 1)
			case "unknown":
				raw = append([]byte(`{"password":"synthetic-private-marker",`), raw[1:]...)
			case "trailing":
				raw = append(raw, []byte("{}")...)
			}
			require.NoError(t, os.WriteFile(f.filename, raw, 0600))
			owned, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
			require.Error(t, err)
			require.Nil(t, owned)
			require.NotContains(t, err.Error(), "synthetic-private-marker")
			// A rejected load releases its ownership without changing the pin.
			store, err := registry.Open(f.doc.RegistryDirectory, f.doc.RegistryConfiguration)
			require.NoError(t, err)
			head, err := store.CurrentRevision()
			require.NoError(t, err)
			require.Equal(t, f.doc.Revision, head)
			require.NoError(t, store.Close())
		})
	}
}

func TestIssuerTokenManagerFileValidation(t *testing.T) {
	module := filepath.Join(t.TempDir(), "provider.dll")
	valid := "pkcs11:module-path=" + url.QueryEscape(module) + ";token=qualification"
	_, err := IssuerTokenInstance(valid)
	require.NoError(t, err)
	for _, suffix := range []string{";pin-value=secret", ";pin-source=/tmp/pin", ";token=second", "?pin-value=secret", ";unused=x"} {
		_, err := IssuerTokenInstance(valid + suffix)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret")
	}
}
