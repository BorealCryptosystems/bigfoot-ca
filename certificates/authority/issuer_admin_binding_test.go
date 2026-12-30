// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"path/filepath"
	"testing"

	adminstore "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/nosql"
	"github.com/stretchr/testify/require"
)

func TestIssuerStoredAdapterBinding(t *testing.T) {
	raw, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "admin.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, raw.Close()) })
	store, err := adminstore.New(raw, "authority")
	require.NoError(t, err)
	stored, err := ProvisionerToLinkedca(&provisioner.OIDC{Type: "OIDC", Name: "users", ClientID: "users"})
	require.NoError(t, err)
	require.NoError(t, store.CreateProvisioner(t.Context(), stored))
	declared := provisioner.List{&provisioner.K8sSA{Type: "K8sSA", Name: "users", ID: stored.Id}}
	runtime := &IssuerRuntime{owner: &runtimeOwner{}}
	require.NoError(t, runtime.bindProvisioners(declared))
	a := &Authority{
		config: &config.Config{AuthorityConfig: &config.AuthConfig{
			EnableAdmin: true, Provisioners: declared,
		}},
		issuerRuntime: runtime,
		adminDB:       store,
	}
	// The real administration store disagrees with the declared type. Reject
	// before provider initialization or publishing a replacement collection.
	require.ErrorIs(t, a.ReloadAdminResources(t.Context()), registry.ErrConflict)
	require.Nil(t, a.provisioners)
	require.Equal(t, declared, a.config.AuthorityConfig.Provisioners)
	require.Equal(t, provisioner.TypeK8sSA, runtime.owner.adapters[stored.Id])
}
