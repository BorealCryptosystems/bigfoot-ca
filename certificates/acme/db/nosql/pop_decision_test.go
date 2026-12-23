// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nosql

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	adminstore "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql/database"
)

func testPoPRequest() popTraceRequest {
	return poPRequestIdentity("ML-KEM-512", sha256.Sum256([]byte("order")))
}

func testPoPDecision() casapi.KEMIssuanceDecision {
	return casapi.KEMIssuanceDecision{
		Serial:            "1",
		IssuerFingerprint: sha256.Sum256([]byte("public test issuer")),
		DecisionHash:      sha256.Sum256([]byte("public test decision")),
	}
}

func TestPoPReservedSerialAndDecision(t *testing.T) {
	db := newEABAccountTestDB(t)
	trace := popTrace{
		Request: testPoPRequest(),
		Version: 3, Phase: popTraceReserved, Decision: testPoPDecision(),
		AccountID: "account", OrderID: "first", ProvisionerID: "provisioner",
		FinalizerID: "owner", UpdatedAt: time.Now().UTC(),
	}
	first := new(database.Tx)
	if err := trace.reserveSerial(first); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Update(first); err != nil {
		t.Fatal(err)
	}
	if trace.checkDecision(context.Background()) {
		t.Fatal("missing issuance decision accepted")
	}
	ctx := casapi.WithKEMIssuanceDecision(context.Background(), trace.Decision)
	if !trace.checkDecision(ctx) {
		t.Fatal("matching issuance decision rejected")
	}
	for _, what := range []string{"serial", "issuer", "policy", "order", "profile-revision"} {
		altered := trace
		switch what {
		case "serial":
			altered.Decision.Serial = "2"
		case "issuer":
			altered.Decision.IssuerFingerprint[0] ^= 1
		case "policy":
			altered.Decision.DecisionHash[0] ^= 1
		case "profile-revision":
			altered.Request.ProfileRevision = "unknown"
		case "order":
			altered.OrderID = "second"
		}
		if what != "order" && what != "profile-revision" && altered.checkDecision(ctx) {
			t.Fatalf("%s modification accepted", what)
		}
		tx := new(database.Tx)
		if err := altered.compareSerial(tx); err != nil {
			t.Fatal(err)
		}
		if err := db.db.Update(tx); err == nil {
			t.Fatalf("serial binding accepted modified %s", what)
		}
	}
	trace.OrderID = "second"
	next := new(database.Tx)
	if err := trace.reserveSerial(next); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Update(next); err == nil {
		t.Fatal("reserved serial reused")
	}
	trace.Phase = popTraceSigned
	trace.Engaged = true
	trace.Serial = "2"
	trace.DERHash = sha256.Sum256([]byte("different signed chain"))
	raw, err := json.Marshal(trace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodePoPTrace(trace.OrderID, raw); err == nil {
		t.Fatal("unreserved signed serial accepted")
	}
}

func newAdminPoPRevision(t *testing.T, db *DB) *popTrace {
	t.Helper()
	admin, err := adminstore.New(db.db, "test-authority")
	if err != nil {
		t.Fatal(err)
	}
	details := &linkedca.ACMEProvisioner{
		KemEnrollment: &linkedca.KEMEnrollment{
			AllowedMethods:            []string{"acme-pop-01"},
			DefaultMethod:             "acme-pop-01",
			RequireCryptographicProof: true,
		},
		KemPolicy: &linkedca.KEMPolicy{AllowedProfiles: []string{"ML-KEM-512"}},
	}
	p := &linkedca.Provisioner{
		Type:    linkedca.Provisioner_ACME,
		Name:    "pop-test",
		Details: &linkedca.ProvisionerDetails{Data: &linkedca.ProvisionerDetails_ACME{ACME: details}},
	}
	if err := admin.CreateProvisioner(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	trace := &popTrace{Decision: testPoPDecision(), ProvisionerID: p.Id}
	trace.Decision.AdminAuthorityID = "test-authority"
	trace.Decision.AdminRevision = details.KemRevision
	if details.KemRevision == "" {
		t.Fatal("missing initial administration revision")
	}
	return trace
}

func TestPoPAdminRevisionFence(t *testing.T) {
	db := newEABAccountTestDB(t)
	trace := newAdminPoPRevision(t, db)
	positive := new(database.Tx)
	if err := db.fencePoPRevision(positive, trace); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Update(positive); err != nil {
		t.Fatal(err)
	}
	stale := new(database.Tx)
	if err := db.fencePoPRevision(stale, trace); err != nil {
		t.Fatal(err)
	}
	altered := *trace
	altered.Decision.AdminAuthorityID = "different-authority"
	if err := db.fencePoPRevision(new(database.Tx), &altered); err == nil {
		t.Fatal("foreign authority accepted")
	}
	altered = *trace
	altered.Decision.AdminRevision = "different-revision"
	if err := db.fencePoPRevision(new(database.Tx), &altered); err == nil {
		t.Fatal("stale administration revision accepted")
	}
	if err := db.db.Del([]byte("provisioners"), []byte(trace.ProvisionerID)); err != nil {
		t.Fatal(err)
	}
	if err := db.db.Update(stale); err == nil {
		t.Fatal("administration deletion between validation and commit went unnoticed")
	}
	if err := db.fencePoPRevision(new(database.Tx), trace); err == nil {
		t.Fatal("missing provisioner accepted")
	}
}
