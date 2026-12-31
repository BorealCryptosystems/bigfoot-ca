// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func initializeIssuerFileAdministration(t *testing.T, cfg *config.Config, store *registry.Store, shared *testutil.SQLBackend, additional ...string) (*provisioner.JWK, []authority.IssuerAdminGrant) {
	t.Helper()
	cfg.AuthorityConfig.AuthorityID = store.AuthorityID().String()
	cfg.AuthorityConfig.EnableAdmin = true
	initial := provisioner.List{cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1]}
	require.Equal(t, "witness", initial[0].GetName())
	subject := "operator"
	cfg.AuthorityConfig.Provisioners = nil
	if shared == nil {
		require.NoError(t, InitializeLocalAdministration(cfg, initial, "operator"))
	} else {
		subject = authority.InitialAdminSubject
		cfg.AuthorityConfig.Provisioners = initial
		prepareSharedAuthorityFixture(t, cfg, *shared)
		witness := initial[0].(*provisioner.JWK)
		original := witness.SignaturePolicy
		witness.SignaturePolicy = &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}}
		_, err := New(cfg, WithQuiet(true))
		require.ErrorContains(t, err, "shared signature profile differs")
		witness.SignaturePolicy = original
		witness.Name = "absent"
		_, err = New(cfg, WithQuiet(true))
		require.ErrorContains(t, err, "shared signature profile differs")
		witness.Name = "witness"
		declared, err := New(cfg, WithQuiet(true))
		require.NoError(t, err)
		require.NoError(t, declared.Stop())
		cfg.AuthorityConfig.Provisioners = nil
		cfg.AuthorityConfig.Admins = nil
	}
	bootstrap, err := New(cfg, WithQuiet(true))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, bootstrap.Stop()) })
	login, err := bootstrap.auth.LoadProvisionerByName("witness")
	require.NoError(t, err)
	first, ok := bootstrap.auth.LoadAdminBySubProv(subject, login.GetName())
	require.True(t, ok)
	second := &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN, ProvisionerId: login.GetID(), Subject: "observer"}
	require.NoError(t, bootstrap.auth.StoreAdmin(t.Context(), second, login))
	if shared != nil {
		checkSharedProfile(t, bootstrap.auth, login, first)
	}
	grant := authority.IssuerAdminGrant{
		Authority: store.AuthorityID(), AdminAuthority: first.AuthorityId, AdminID: first.Id,
		LoginProvisioner: login.GetID(), TargetProvisioner: login.GetID(), Read: true,
	}
	grants := []authority.IssuerAdminGrant{grant}
	for _, name := range additional {
		extra := &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN, ProvisionerId: login.GetID(), Subject: name}
		require.NoError(t, bootstrap.auth.StoreAdmin(t.Context(), extra, login))
		g := grant
		g.AdminID = extra.Id
		grants = append(grants, g)
	}
	require.NoError(t, bootstrap.Stop())
	// The offline issuer plan requires the public declaration of each bound
	// provisioner. Runtime authentication still loads the initialized database.
	cfg.AuthorityConfig.Provisioners = provisioner.List{login}
	return login.(*provisioner.JWK), grants
}

func checkSharedProfile(t *testing.T, a *authority.Authority, login provisioner.Interface, actor *linkedca.Admin) {
	t.Helper()
	ctx := linkedca.NewContextWithAdmin(t.Context(), actor)
	require.NoError(t, a.ReloadAdminResources(ctx))
	refreshed, err := a.LoadProvisionerByName(login.GetName())
	require.NoError(t, err)
	require.Equal(t, login.GetID(), refreshed.GetID())
	login = refreshed
	store := a.GetAdminDatabase()
	current, err := store.GetProvisioner(ctx, login.GetID())
	require.NoError(t, err)
	policy, revision, ok := provisioner.SignedSubjectSettings(login)
	require.True(t, ok)
	require.NotEmpty(t, revision)
	require.Equal(t, revision, admin.ProfileRevision(current))
	require.Equal(t, []string{"P-256"}, policy.AllowedECDSACurves)
	changed := proto.Clone(current).(*linkedca.Provisioner)
	admin.SignaturePolicy(changed).AllowedEcdsaCurves.Values = []string{"P-384"}
	require.ErrorContains(t, a.UpdateProvisioner(ctx, changed), "profile policies require an exclusive local administration store")
	require.ErrorContains(t, store.UpdateProvisioner(ctx, changed), "profile update not authorized for this revision")
	ctx = admin.WithProfileDeleteMatch(ctx, strconv.Quote(revision))
	require.ErrorContains(t, a.RemoveProvisioner(ctx, login.GetID()), "cannot remove a shared provisioner profile")
	require.ErrorContains(t, store.DeleteProvisioner(ctx, login.GetID()), "cannot delete unversioned profile controls")
	after, err := store.GetProvisioner(ctx, login.GetID())
	require.NoError(t, err)
	require.True(t, proto.Equal(current, after))
	intact, err := store.GetAdmins(ctx)
	require.NoError(t, err)
	require.Len(t, intact, 2)
}

func issuerFileAdminClient(t *testing.T, f issuerFileFixture, subject string, intermediate ...*x509.Certificate) *AdminClient {
	t.Helper()
	issuer, err := pemutil.ReadCertificate(f.cfg.Root[0])
	require.NoError(t, err)
	chain := append(intermediate, issuer)
	issuer = chain[0]
	source := f.doc.Sources[0].Local
	if source == nil {
		source = f.doc.Sources[0].Software
	}
	require.NotNil(t, source)
	password, err := os.ReadFile(source.PasswordFile)
	require.NoError(t, err)
	defer clear(password)
	issuerKey, err := pemutil.Read(source.Reference, pemutil.WithPassword(password))
	require.NoError(t, err)
	extension, err := (&provisioner.Extension{Type: provisioner.TypeJWK, Name: "witness"}).ToExtension()
	require.NoError(t, err)
	key := issuerAdminSigningKey(t, "")
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	now := time.Now()
	raw, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: subject},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{extension},
	}, issuer, key.Public(), issuerKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	client, err := NewAdminClient("https://"+f.cfg.Address,
		WithRootFile(f.cfg.ServiceTLS.Root), WithAdminX5C(append([]*x509.Certificate{leaf}, chain...), key, ""))
	require.NoError(t, err)
	return client
}

func TestIssuerServiceAdministrationSDK(t *testing.T) {
	exerciseIssuerServiceAdministration(t, "")
}

func TestIssuerServiceAdministrationCLI(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseIssuerServiceAdministration(t, binary)
}

func exerciseIssuerServiceAdministration(t *testing.T, binary string) {
	t.Helper()
	f := issuerFileSetupMode(t, "local", true)
	owned, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owned.Close()) })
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
		http: native.http, base: "https://" + f.cfg.Address, credentials: issuerFileAdminClient(t, f, "operator"),
		sdk: binary == "", binary: binary, root: f.cfg.ServiceTLS.Root,
	}
	const current = "/issuer-revisions/current"
	var view authority.RevisionView
	require.NoError(t, json.Unmarshal(actor.call(t, "GET", current, nil, http.StatusOK), &view))
	require.Equal(t, f.doc.Revision.Number, view.Revision)
	require.Len(t, view.Issuers, 1)
	require.Equal(t, f.generation, view.Issuers[0].Generation)
	other := actor
	other.credentials = issuerFileAdminClient(t, f, "observer")
	other.call(t, "GET", current, nil, http.StatusForbidden)
	anonymous := actor
	anonymous.credentials = nil
	anonymous.call(t, "GET", current, nil, http.StatusUnauthorized)
	require.NoError(t, instance.Stop())
	require.NoError(t, owned.Close())
	reopened, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
	require.NoError(t, err)
	_, err = reopened.Service().Runtime().EnableAdministration(f.doc.Administration)
	require.ErrorIs(t, err, registry.ErrConflict)
	require.NoError(t, reopened.Close())
}
