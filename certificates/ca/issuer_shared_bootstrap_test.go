// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/google/uuid"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

func sharedBootstrapSetup(t *testing.T, target testutil.SQLBackend, portable bool) bootstrapFixture {
	t.Helper()
	return sharedBootstrapSource(t, target, portable, false)
}

func sharedBootstrapSource(t *testing.T, target testutil.SQLBackend, portable, token bool) bootstrapFixture {
	t.Helper()
	doc, manifest, public := issuerInitializationFixture(t, registry.Engine(target.Name), "local")
	if token {
		key, source, selection, manager, closeProvider := issuerTokenTestKey(t)
		spki, err := x509.MarshalPKIXPublicKey(key.Public())
		require.NoError(t, err)
		ref := source.Reference()
		closeProvider()
		public = spki
		require.NoError(t, os.WriteFile(doc.PublicKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}), 0600))
		doc.Source = IssuerSourceFile{KeyRef: hex.EncodeToString(ref[:]), Token: selection}
		doc.TokenManagers = []IssuerTokenManager{*manager}
	} else if portable {
		_, profile, err := decision.ParseSigningKey(public)
		require.NoError(t, err)
		doc.Source.LocalKeyRef = fixtureLocalPin(t, doc.Source.Local, profile)
	}
	secret := filepath.Join(t.TempDir(), "connection")
	require.NoError(t, os.WriteFile(secret, []byte(target.DSN), 0600))
	maintenancetest.PrivateFile(t, secret)
	doc.RegistryDatabase = &IssuerRegistryDatabase{Type: target.Name, DataSourceFile: secret, MaxOpenConns: 4, SQLOperationTimeout: "15s"}
	f := bootstrapSetupWithKey(t, doc, manifest, public)
	f.doc.Service.ReplicaID = uuid.New()
	f.doc.Replicas = &registry.ReplicaRequirement{Members: []uuid.UUID{f.doc.Service.ReplicaID, uuid.New()}, MaxAgeSeconds: 120}
	writeBootstrap(t, f.file, f.doc)
	return f
}

func fixtureLocalPin(t *testing.T, key *IssuerFileKey, profile decision.Algorithm) string {
	t.Helper()
	pass, err := os.ReadFile(key.PasswordFile)
	require.NoError(t, err)
	defer clear(pass)
	pin := issuers.Local(profile, key.Reference, pass).Reference()
	return hex.EncodeToString(pin[:])
}

// The test operator provisions the second replica independently. No service
// code transfers a key, a credential or a provider location between nodes.
func secondReplicaFiles(t *testing.T, service IssuerServiceFile, profile decision.Algorithm) IssuerServiceFile {
	t.Helper()
	home := t.TempDir()
	maintenancetest.PrivateDirectory(t, home)
	copyPrivate := func(src, name string) string {
		dst := filepath.Join(home, name)
		data, err := os.ReadFile(src)
		require.NoError(t, err)
		defer clear(data)
		require.NoError(t, os.WriteFile(dst, data, 0600))
		maintenancetest.PrivateFile(t, dst)
		return dst
	}
	for _, name := range []string{"init.json", "registry.json"} {
		copyPrivate(filepath.Join(service.RegistryDirectory, name), name)
	}
	observed, err := registry.Published(home)
	require.NoError(t, err)
	require.Equal(t, service.RegistryConfiguration, observed)
	service.RegistryDirectory = home
	db := *service.RegistryDatabase
	db.DataSourceFile = copyPrivate(db.DataSourceFile, "connection")
	service.RegistryDatabase = &db
	src := service.Sources[0]
	if src.Token != nil {
		require.Len(t, service.TokenManagers, 1)
		manager := service.TokenManagers[0]
		manager.PINFile = copyPrivate(manager.PINFile, "pin")
		service.TokenManagers = []IssuerTokenManager{manager}
		return service
	}
	src.Local = &IssuerFileKey{Reference: copyPrivate(src.Local.Reference, "issuer.key"), PasswordFile: copyPrivate(src.Local.PasswordFile, "factor")}
	pin := fixtureLocalPin(t, src.Local, profile)
	require.NotEqual(t, src.LocalKeyRef, pin)
	src.LocalKeyRef = pin
	service.Sources = []IssuerSourceFile{src}
	return service
}

func TestIssuerSharedBootstrap(t *testing.T) {
	for _, target := range testutil.SQLBackends(t) {
		t.Run(target.Name, func(t *testing.T) {
			f := sharedBootstrapSetup(t, target, false)
			missing := f.doc
			missing.Replicas = nil
			missingFile := filepath.Join(t.TempDir(), "missing-replicas.json")
			writeBootstrap(t, missingFile, missing)
			_, err := PrepareInitialIssuerRevision(t.Context(), f.cfg, missingFile)
			require.ErrorIs(t, err, ErrIssuerServiceFile)
			ref, err := PrepareInitialIssuerRevision(t.Context(), f.cfg, f.file)
			require.NoError(t, err)
			require.NoError(t, PublishInitialIssuerCRL(t.Context(), f.cfg, f.file, ref, f.scope))
			_, err = ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, ref)
			require.Error(t, err, "missing required replica cannot be ignored")
			second := f.doc
			second.Service.ReplicaID = f.doc.Replicas.Members[1]
			otherFile := filepath.Join(t.TempDir(), "replica-B.json")
			writeBootstrap(t, otherFile, second)
			require.NoError(t, ConfirmInitialIssuerReplica(t.Context(), f.cfg, otherFile, ref))
			service, err := ActivateInitialIssuerRevision(t.Context(), f.cfg, f.file, ref)
			require.NoError(t, err)
			require.NotNil(t, service)
			// Keep B open across the stale bootstrap call. A conflict alone
			// would also be returned if that call had replaced B's incarnation.
			b := second.Service
			b.Revision = service.Revision
			live, err := openIssuerRegistry(b.RegistryDirectory, b.RegistryConfiguration, b.RegistryDatabase)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, live.Close()) })
			_, err = openIssuerGuard(live, b)
			require.NoError(t, err)
			assertCurrent := func() {
				head, err := live.CurrentRevision()
				require.NoError(t, err)
				require.Equal(t, service.Revision, head)
			}
			assertCurrent()
			require.ErrorIs(t, ConfirmInitialIssuerReplica(t.Context(), f.cfg, otherFile, ref), registry.ErrConflict)
			assertCurrent()
			// The ordinary loader, native HTTPS route, policy refusal and restart
			// use this exact shared registry; no embedded-store fallback exists.
			prepareSharedAuthorityFixture(t, f.cfg, target)
			f.serve(t, *service)
		})
	}
}
