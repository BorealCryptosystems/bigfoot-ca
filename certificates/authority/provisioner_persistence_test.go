// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	adminstore "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql"
	"google.golang.org/protobuf/proto"
)

func TestDisabledProfileDeletionRevision(t *testing.T) {
	for _, p := range []provisioner.Interface{
		&provisioner.JWK{PolicyRevision: "current"},
		&provisioner.ACME{KEMRevision: "current"},
	} {
		disabled := provisioner.Uninitialized{Interface: p, Reason: errors.New("disabled")}
		for _, entry := range []provisioner.Interface{disabled, &disabled} {
			rev := cachedProfileRevision(entry)
			if rev != "current" || admin.CheckProfileDelete(t.Context(), rev) == nil {
				t.Fatal("disabled provisioner lost its delete precondition")
			}
			ctx := linkedca.NewContextWithAdmin(t.Context(), &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN})
			if admin.CheckProfileDelete(admin.WithProfileDeleteMatch(ctx, strconv.Quote("previous")), rev) == nil {
				t.Fatal("accepted stale revision")
			}
			if err := admin.CheckProfileDelete(admin.WithProfileDeleteMatch(ctx, strconv.Quote("current")), rev); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// The hook closes the real bbolt store only after validation. Both the write
// and any subsequent reload go through the regular storage implementation.
type observedProvisionerStore struct {
	*adminstore.DB
	beforeWrite func()
}

func (s *observedProvisionerStore) UpdateProvisioner(ctx context.Context, p *linkedca.Provisioner) error {
	s.beforeWrite()
	return s.DB.UpdateProvisioner(ctx, p)
}

func TestProvisionerPolicyPublishedOnlyAfterPersistence(t *testing.T) {
	const issuerName = "id-MLDSA44-Ed25519-SHA512"
	const extraName = "id-MLDSA65-ECDSA-P256-SHA512"
	issuer, err := composite.ProfileFromName(issuerName)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := composite.ProfileFromName(extraName)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"unavailable", "confirmed", "duplicate"} {
		t.Run(scenario, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(t.TempDir(), "admin.db")
			raw, err := nosql.New("bbolt", path)
			check(err)
			t.Cleanup(func() {
				if raw != nil {
					if err := raw.Close(); err != nil {
						t.Error(err)
					}
				}
			})
			store, err := adminstore.New(raw, "authority")
			check(err)
			watched := &observedProvisionerStore{DB: store}
			ctx := admin.NewContext(t.Context(), watched)
			ctx = linkedca.NewContextWithAdmin(ctx, &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN})
			cfg := &config.Config{
				SkipValidation:  true,
				AuthorityConfig: &config.AuthConfig{EnableAdmin: true, X509Profile: issuerName},
			}
			cfg.Init()
			a, err := New(cfg, WithSkipInit(), WithAdminDB(watched))
			check(err)
			check(a.ReloadAdminResources(ctx))
			create := func(name string) *linkedca.Provisioner {
				t.Helper()
				p := &linkedca.Provisioner{
					Name: name, Type: linkedca.Provisioner_ACME,
					Details: &linkedca.ProvisionerDetails{
						Data: &linkedca.ProvisionerDetails_ACME{
							ACME: &linkedca.ACMEProvisioner{
								SignaturePolicy: &linkedca.SignaturePolicy{AllowedProfiles: []string{issuerName}},
							},
						},
					},
				}
				check(a.StoreProvisioner(ctx, p))
				current, err := store.GetProvisioner(ctx, p.Id)
				check(err)
				return current
			}
			first := create("first")
			second := create("second")
			check(a.ReloadAdminResources(ctx))
			original, err := a.LoadProvisionerByID(first.Id)
			check(err)
			if !provisioner.AllowsCompositeSubject(original, issuer, issuer) ||
				provisioner.AllowsCompositeSubject(original, issuer, extra) {
				t.Fatal("initial policy did not constrain subject profiles")
			}
			next := proto.Clone(first).(*linkedca.Provisioner)
			next.Details.GetACME().SignaturePolicy.AllowedProfiles = []string{issuerName, extraName}
			if scenario == "duplicate" {
				next.Name = second.Name
			}
			attempted := false
			watched.beforeWrite = func() {
				attempted = true
				if a.adminMutex.TryRLock() {
					a.adminMutex.RUnlock()
					t.Fatal("writer lock not held across persistence")
				}
				if active, ok := a.provisioners.Load(first.Id); !ok || active != original {
					t.Fatal("candidate policy exposed before write")
				}
				if scenario == "unavailable" {
					check(raw.Close())
					raw = nil
				}
			}
			err = a.UpdateProvisioner(ctx, next)
			confirmed := scenario == "confirmed"
			if attempted != (scenario != "duplicate") || (err == nil) != confirmed {
				t.Fatalf("unexpected write outcome: attempted=%v, err=%v", attempted, err)
			}
			assertActive := func() {
				t.Helper()
				byID, err := a.LoadProvisionerByID(first.Id)
				check(err)
				byName, err := a.LoadProvisionerByName(first.Name)
				check(err)
				if byID != byName || !provisioner.AllowsCompositeSubject(byID, issuer, issuer) ||
					provisioner.AllowsCompositeSubject(byID, issuer, extra) != confirmed {
					t.Fatal("active provisioner does not match the last confirmed policy")
				}
				if !confirmed && cachedProfileRevision(byID) != admin.ProfileRevision(first) {
					t.Fatal("failed update changed the policy revision")
				}
			}
			assertActive()
			if raw == nil {
				if err := a.ReloadAdminResources(ctx); err == nil {
					t.Fatal("unexpected reload from unavailable store")
				}
				assertActive()
				raw, err = nosql.New("bbolt", path)
				check(err)
				watched.DB, err = adminstore.New(raw, "authority")
				check(err)
			}
			check(a.ReloadAdminResources(ctx))
			assertActive()
		})
	}
}
