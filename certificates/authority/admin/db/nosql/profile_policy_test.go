// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql"
	"google.golang.org/protobuf/proto"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
)

func TestProfileRevisionReservation(t *testing.T) {
	raw, err := nosql.New("bbolt", filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := raw.Close(); err != nil {
			t.Error(err)
		}
	}()
	db, err := New(raw, "authority")
	if err != nil {
		t.Fatal(err)
	}
	ctx := linkedca.NewContextWithAdmin(context.Background(), &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN})
	ac := &linkedca.ACMEProvisioner{
		KemPolicy: &linkedca.KEMPolicy{AllowedProfiles: []string{"ML-KEM-768"}},
		KemEnrollment: &linkedca.KEMEnrollment{
			AllowedMethods: []string{"acme-pop-01"}, DefaultMethod: "acme-pop-01", RequireCryptographicProof: true,
		},
		PublicDnsOnly: true,
	}
	p := &linkedca.Provisioner{
		Type: linkedca.Provisioner_ACME, Name: "proof",
		Details: &linkedca.ProvisionerDetails{Data: &linkedca.ProvisionerDetails_ACME{ACME: ac}},
	}
	if err := db.CreateProvisioner(ctx, p); err != nil {
		t.Fatal(err)
	}
	p, err = db.GetProvisioner(ctx, p.Id)
	if err != nil {
		t.Fatal(err)
	}
	read := func() []byte {
		t.Helper()
		row, err := raw.Get([]byte("provisioners"), []byte(p.Id))
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	row := read()
	rev, err := KEMRevisionFromRecord(row, db.AuthorityID(), p.Id)
	if err != nil || rev == "" || rev != admin.ProfileRevision(p) {
		t.Fatalf("reservation mismatch: %v", err)
	}
	if _, err := KEMRevisionFromRecord(row, "foreign", p.Id); err == nil {
		t.Fatal("foreign authority accepted")
	}
	if _, err := KEMRevisionFromRecord(row, db.AuthorityID(), "other"); err == nil {
		t.Fatal("foreign provisioner accepted")
	}
	if _, err := KEMRevisionFromRecord(row[:len(row)/2], db.AuthorityID(), p.Id); err == nil {
		t.Fatal("truncated record accepted")
	}
	clone := func() *linkedca.Provisioner { return proto.Clone(p).(*linkedca.Provisioner) }
	ordinary := linkedca.NewContextWithAdmin(ctx, &linkedca.Admin{Type: linkedca.Admin_ADMIN})
	if _, err := db.PrepareProfileUpdate(ordinary, clone()); err == nil {
		t.Fatal("ordinary admin accepted")
	}
	lost := clone()
	lost.Details.GetACME().PublicDnsOnly = false
	if _, err := db.PrepareProfileUpdate(ctx, lost); err == nil {
		t.Fatal("DNS restriction silently removed")
	}
	if err := db.UpdateProvisioner(ctx, lost); err == nil {
		t.Fatal("unprepared change accepted")
	}
	a, b := clone(), clone()
	a.Details.GetACME().KemPolicy.AllowedProfiles = []string{"ML-KEM-1024"}
	first, err := db.PrepareProfileUpdate(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	second, err := db.PrepareProfileUpdate(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateProvisioner(first, a); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateProvisioner(second, b); err == nil {
		t.Fatal("stale concurrent write accepted")
	}
	fresh, err := KEMRevisionFromRecord(read(), db.AuthorityID(), p.Id)
	if err != nil || fresh == rev || fresh != admin.ProfileRevision(a) {
		t.Fatalf("new revision not persisted: %v", err)
	}
	if err := db.DeleteProvisioner(admin.WithProfileDeleteMatch(ctx, strconv.Quote(rev)), p.Id); err == nil {
		t.Fatal("stale delete accepted")
	}
	if err := db.DeleteProvisioner(admin.WithProfileDeleteMatch(ctx, strconv.Quote(fresh)), p.Id); err != nil {
		t.Fatal(err)
	}
	if _, err := KEMRevisionFromRecord(read(), db.AuthorityID(), p.Id); err == nil {
		t.Fatal("deleted policy accepted")
	}
}

func TestReplacementAdministration(t *testing.T) {
	for _, engine := range []string{"bbolt", "badgerv1", "badgerv2"} {
		t.Run(engine, func(t *testing.T) { testReplacementAdministration(t, engine) })
	}
}

func testReplacementAdministration(t *testing.T, engine string) {
	raw, err := nosql.New(engine, filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := raw.Close(); err != nil {
			t.Error(err)
		}
	})
	a, err := New(raw, "authority")
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(raw, "authority")
	if err != nil {
		t.Fatal(err)
	}
	ctx := linkedca.NewContextWithAdmin(t.Context(), &linkedca.Admin{Type: linkedca.Admin_SUPER_ADMIN})
	p := &linkedca.Provisioner{
		Type: linkedca.Provisioner_ACME, Name: "issuer",
		Details: &linkedca.ProvisionerDetails{Data: &linkedca.ProvisionerDetails_ACME{ACME: &linkedca.ACMEProvisioner{ReplacementIdentifierPolicy: "overlap"}}},
	}
	if err = a.CreateProvisioner(ctx, p); err != nil {
		t.Fatal(err)
	}
	read := func(want string) *linkedca.Provisioner {
		t.Helper()
		q, err := b.GetProvisioner(ctx, p.Id)
		if err != nil || q.GetDetails().GetACME().GetReplacementIdentifierPolicy() != want || admin.ProfileRevision(q) == "" {
			t.Fatalf("policy read: %v", err)
		}
		return q
	}
	first := read("overlap")
	second := read("overlap")
	for _, v := range []string{"", "Overlap", "other"} {
		q := read("overlap")
		q.GetDetails().GetACME().ReplacementIdentifierPolicy = v
		if _, err = a.PrepareProfileUpdate(ctx, q); err == nil {
			t.Fatal("ignored or invalid policy accepted")
		}
	}
	first.GetDetails().GetACME().ReplacementIdentifierPolicy = "exact"
	if _, err = a.PrepareProfileUpdate(t.Context(), first); err == nil {
		t.Fatal("missing principal accepted")
	}
	x, err := a.PrepareProfileUpdate(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	y, err := b.PrepareProfileUpdate(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.UpdateProvisioner(x, first); err != nil {
		t.Fatal(err)
	}
	if err = b.UpdateProvisioner(y, second); err == nil {
		t.Fatal("stale revision accepted")
	}
	if admin.ProfileRevision(read("exact")) != admin.ProfileRevision(first) {
		t.Fatal("revision lost")
	}
}
