// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type pendingIssuerFixture struct {
	issuerFileFixture
	configuration string
	manifest      string
	candidate     registry.Digest
	scope         registry.Digest
	publication   registry.CRLStatus
	nextIssuerDER []byte
}

func preparedIssuerFixture(t *testing.T) pendingIssuerFixture {
	t.Helper()
	f := issuerFileSetupMode(t, "local", true)
	f.doc.Administration[0].Validate = true
	f.doc.Administration[0].Activate = true
	f.doc.Administration[0].Restrict = true
	writeIssuerDocument(t, f.filename, f.doc)
	store, err := registry.Open(f.doc.RegistryDirectory, f.doc.RegistryConfiguration)
	require.NoError(t, err)
	storeOpen := true
	t.Cleanup(func() {
		if storeOpen {
			require.NoError(t, store.Close())
		}
	})
	policies, err := storedIssuerPolicies(store, f.doc.Revision.Candidate, time.Now())
	require.NoError(t, err)
	policies.Certificates[0].Provisioner.Issue = decision.Deny
	digest, err := policies.Digest(time.Now())
	require.NoError(t, err)
	plan, err := f.cfg.ConfiguredIssuerPlan()
	require.NoError(t, err)
	scope := plan.Spec().Issuers[0].CRLScope
	publication, err := store.CRLStatus(scope)
	require.NoError(t, err)
	approval := sha256.Sum256([]byte(uuid.NewString()))
	proposal := registry.Proposal{
		Authority:    store.AuthorityID(),
		Epoch:        store.Epoch(),
		Expected:     f.doc.Revision.Number,
		Previous:     f.doc.Revision.Candidate,
		Policy:       digest,
		Approval:     approval,
		Participants: []uuid.UUID{f.doc.RegistryConfiguration.Site.Domain},
		Spec:         plan.Spec(),
	}
	candidate, err := store.PrepareRevision(proposal, time.Now())
	require.NoError(t, err)
	require.NoError(t, store.Close())
	storeOpen = false
	configuration := filepath.Join(t.TempDir(), "candidate-ca.json")
	require.NoError(t, f.cfg.Save(configuration))
	manifest := filepath.Join(t.TempDir(), "candidate.json")
	doc := IssuerBootstrapFile{
		Service:  f.doc,
		Approval: approval,
		Policies: policies,
	}
	doc.Service.Administration = nil
	writeBootstrap(t, manifest, doc)
	p := pendingIssuerFixture{
		issuerFileFixture: f,
		configuration:     configuration,
		manifest:          manifest,
		candidate:         candidate,
		scope:             scope,
		publication:       publication,
	}
	p.writePending(t)
	return p
}

func (f pendingIssuerFixture) writePending(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.doc)
	require.NoError(t, err)
	var document map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &document))
	document["pendingRevision"], err = json.Marshal(map[string]any{
		"configuration": f.configuration,
		"manifest":      f.manifest,
		"candidate":     hex.EncodeToString(f.candidate[:]),
	})
	require.NoError(t, err)
	raw, err = json.Marshal(document)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.filename, raw, 0600))
}

func TestIssuerPendingRevisionSDK(t *testing.T) {
	exerciseIssuerPendingRevision(t, "")
}

func TestIssuerPendingRevisionCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseIssuerPendingRevision(t, binary)
}

func exerciseIssuerPendingRevision(t *testing.T, binary string) {
	t.Helper()
	f := preparedIssuerFixture(t)
	exerciseLoadedPendingRevision(t, binary, f, f.cfg)
}

func exerciseLoadedPendingRevision(t *testing.T, binary string, f pendingIssuerFixture, next *config.Config) {
	t.Helper()
	owned, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owned.Close()) })
	status, err := owned.Service().Runtime().Current()
	require.NoError(t, err)
	require.Equal(t, f.doc.Revision, status.Revision, "loading must not activate")
	publication, err := owned.store.CRLStatus(f.scope)
	require.NoError(t, err)
	require.Equal(t, f.publication, publication, "loading must not publish")
	instance, err := New(f.cfg, WithQuiet(true), WithIssuerService(owned.Service()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Stop()) })
	roots := serveBudgetListener(t, instance, instance.srv, f.listeners[0])
	root, err := authority.LoadServiceTLSRoot(f.cfg.ServiceTLS.Root)
	require.NoError(t, err)
	roots.AddCert(root)
	serveBudgetListener(t, instance, instance.insecureSrv, f.listeners[1])
	native := newTransitionClient(t, f.cfg, roots, f.signer)
	actor := issuerAPIClient{
		http:        native.http,
		base:        "https://" + f.cfg.Address,
		credentials: issuerFileAdminClient(t, f.issuerFileFixture, "operator"),
		sdk:         binary == "",
		binary:      binary,
		root:        f.cfg.ServiceTLS.Root,
	}
	input := map[string]any{
		"authority":        f.doc.RegistryConfiguration.Site.Authority,
		"epoch":            f.doc.RegistryConfiguration.Epoch,
		"expectedRevision": f.doc.Revision.Number,
		"candidate":        hex.EncodeToString(f.candidate[:]),
	}
	native.issue(t, "before.example", false, uuid.Nil, http.StatusCreated)
	other := actor
	other.credentials = issuerFileAdminClient(t, f.issuerFileFixture, "observer")
	other.call(t, "POST", "/issuer-revisions/validate", input, http.StatusForbidden)
	other.call(t, "POST", "/issuer-revisions/activate", input, http.StatusForbidden)
	actor.call(t, "POST", "/issuer-revisions/validate", input, http.StatusOK)
	status, err = owned.Service().Runtime().Current()
	require.NoError(t, err)
	require.Equal(t, f.doc.Revision, status.Revision, "validation must not activate")
	actor.call(t, "POST", "/issuer-revisions/activate", input, http.StatusOK)
	status, err = owned.Service().Runtime().Current()
	require.NoError(t, err)
	require.Equal(t, f.doc.Revision.Number+1, status.Revision.Number)
	require.Equal(t, f.candidate, status.Revision.Candidate)
	if len(f.nextIssuerDER) == 0 {
		native.issue(t, "denied.example", false, uuid.Nil, http.StatusForbidden)
	} else {
		issued := native.issue(t, "next.example", false, uuid.Nil, http.StatusCreated)
		require.Equal(t, f.nextIssuerDER, issued.issuer.Raw)
	}
	actor.call(t, "POST", "/issuer-revisions/activate", input, http.StatusConflict)
	require.NoError(t, instance.Stop())
	require.NoError(t, owned.Close())
	_, err = LoadIssuerService(t.Context(), f.cfg, f.filename)
	require.Error(t, err, "the old independent revision pin must not be adopted")
	raw, err := os.ReadFile(f.manifest)
	require.NoError(t, err)
	var approved IssuerBootstrapFile
	require.NoError(t, json.Unmarshal(raw, &approved))
	f.doc.Sources = approved.Service.Sources
	f.doc.TokenManagers = approved.Service.TokenManagers
	f.doc.OtherRoles = approved.Service.OtherRoles
	f.doc.Revision = status.Revision
	writeIssuerDocument(t, f.filename, f.doc)
	reopened, err := LoadIssuerService(t.Context(), next, f.filename)
	require.NoError(t, err)
	current, err := reopened.Service().Runtime().Current()
	require.NoError(t, err)
	require.Equal(t, status.Revision, current.Revision)
	require.NoError(t, reopened.Close())
}
