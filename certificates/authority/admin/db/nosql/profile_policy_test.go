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
