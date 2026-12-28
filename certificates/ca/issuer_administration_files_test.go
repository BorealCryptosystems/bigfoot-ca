// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestIssuerServiceAdministrationFiles(t *testing.T) {
	f := issuerFileSetup(t, false)
	f.cfg.AuthorityConfig.EnableAdmin = true
	grant := authority.IssuerAdminGrant{
		Authority:      f.doc.RegistryConfiguration.Site.Authority,
		AdminAuthority: "local-administration", AdminID: "reader", LoginProvisioner: "login",
		Read: true,
	}
	writeIssuerAdministrationDocument(t, f, []authority.IssuerAdminGrant{grant})
	owned, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owned.Close()) })
	// The configuration installed the immutable policy through the real
	// runtime; replacing it in this process must remain forbidden.
	_, err = owned.Service().Runtime().EnableAdministration([]authority.IssuerAdminGrant{grant})
	require.ErrorIs(t, err, registry.ErrConflict)
	status, err := owned.Service().Runtime().Current()
	require.NoError(t, err)
	require.Equal(t, f.doc.Revision, status.Revision)
}

func TestIssuerServiceAdministrationFileRefusals(t *testing.T) {
	f := issuerFileSetup(t, false)
	base := authority.IssuerAdminGrant{
		Authority:      f.doc.RegistryConfiguration.Site.Authority,
		AdminAuthority: "local-administration", AdminID: "reader", LoginProvisioner: "login",
		Read: true,
	}
	for _, kind := range []string{"disabled", "foreign-authority", "duplicate", "missing-principal", "missing-target", "retire-without-activation", "capacity"} {
		t.Run(kind, func(t *testing.T) {
			f.cfg.AuthorityConfig.EnableAdmin = kind != "disabled"
			grant := base
			switch kind {
			case "foreign-authority":
				grant.Authority = uuid.New()
			case "missing-principal":
				grant.AdminID = ""
			case "missing-target":
				grant.ReadStatus = true
			case "retire-without-activation":
				grant.Retire = true
			}
			grants := []authority.IssuerAdminGrant{grant}
			if kind == "duplicate" {
				grants = append(grants, grant)
			}
			if kind == "capacity" {
				grants = make([]authority.IssuerAdminGrant, registry.MaxPlanBindings+1)
			}
			writeIssuerAdministrationDocument(t, f, grants)
			owned, err := LoadIssuerService(t.Context(), f.cfg, f.filename)
			require.Error(t, err)
			require.Nil(t, owned)
			store, err := registry.Open(f.doc.RegistryDirectory, f.doc.RegistryConfiguration)
			require.NoError(t, err)
			status, err := store.CurrentRevision()
			require.NoError(t, err)
			require.Equal(t, f.doc.Revision, status)
			require.NoError(t, store.Close())
		})
	}
}

func writeIssuerAdministrationDocument(t *testing.T, f issuerFileFixture, grants []authority.IssuerAdminGrant) {
	t.Helper()
	raw, err := json.Marshal(f.doc)
	require.NoError(t, err)
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &doc))
	doc["administration"], err = json.Marshal(grants)
	require.NoError(t, err)
	raw, err = json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.filename, raw, 0600))
}
