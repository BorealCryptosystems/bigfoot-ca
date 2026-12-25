// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestLegacyDenySet(t *testing.T) {
	ca, der, _, _ := legacyPublicMaterial(t)
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			src := sealedSource(t, engine, ca, der, nil, nil)
			authority := uuid.NewString()
			id, jti := uuid.NewString(), uuid.NewString()
			secret := make([]byte, 48)
			rand.Read(secret)
			src = changeLegacySource(t, src, func(driver nosql.DB) {
				store := &db.DB{DB: driver}
				ok, err := store.UseToken(id, string(secret))
				sourceMust(t, err)
				if !ok {
					t.Fatal("OTT fixture not reserved")
				}
				if engine != registry.BadgerV1 {
					replay, err := db.NewLocalSLHProofReplayStore(store, string(engine))
					sourceMust(t, err)
					ok, err = replay.ReserveSLHProof(authority, "admin", jti, string(secret), time.Now().Add(time.Hour))
					sourceMust(t, err)
					if !ok {
						t.Fatal("proof fixture not reserved")
					}
					sourceMust(t, store.EnableSLHProofCertificateIndex())
					sourceMust(t, store.StorePresentedLocalSLHProofCertificate("p1", der, nil, 1<<20, 1<<20, 2))
					sourceMust(t, store.EnableSLHProofHandles())
					_, err = store.CreateSLHProofHandle(context.Background(), db.SLHProofHandleRecord{
						AuthorityID: authority, LeafThumb: sha256.Sum256(der), AdminID: uuid.NewString(), Method: "GET",
						Route: "/admin", Parameters: map[string]string{}, Expires: time.Now().Add(time.Hour).Unix(),
					})
					sourceMust(t, err)
				}
			})
			snap, err := readSource(src)
			sourceMust(t, err)
			dir := sourcePrivate(t)
			seal, err := stageOrders(context.Background(), dir, engine, snap, nil)
			sourceMust(t, err)
			data, err := OpenLegacySecurity(context.Background(), dir, engine, seal, src.Limits)
			sourceMust(t, err)
			if data.Counts() != snap.securityCounts() || data.Counts().UsedTokens != 1 {
				t.Fatal("security register count changed")
			}
			if hit, err := data.UsedToken(id); err != nil || !hit {
				t.Fatal("replay reservation lost", err)
			}
			if hit, err := data.UsedToken(uuid.NewString()); err != nil || hit {
				t.Fatal("unrelated identifier reserved", err)
			}
			if hit, err := data.ReservedProof(authority, jti); err != nil || hit != (engine != registry.BadgerV1) {
				t.Fatal("proof denial lookup", err)
			}
			if hit, err := data.ReservedProof(uuid.NewString(), jti); err != nil || hit {
				t.Fatal("proof denial crossed authority", err)
			}
			for _, table := range data.rows {
				for key, value := range table {
					if bytes.Contains(value, secret) || bytes.Contains([]byte(key), secret) {
						t.Fatal("bearer retained")
					}
				}
			}
			for _, raw := range data.rows[securityHandles] {
				if !bytes.Equal(raw, []byte{1}) {
					t.Fatal("live handle transferred")
				}
			}
			seal[0] ^= 1
			if _, err := OpenLegacySecurity(context.Background(), dir, engine, seal, src.Limits); err == nil {
				t.Fatal("foreign seal")
			}
		})
	}
}

func TestLegacyAdministrativeEvidence(t *testing.T) {
	ca, der, _, _ := legacyPublicMaterial(t)
	src := sealedSource(t, registry.Bolt, ca, der, nil, nil)
	record, err := json.Marshal(map[string]any{
		"id": admin.DefaultAuthorityID, "authorityID": admin.DefaultAuthorityID,
		"policy": map[string]bool{"allowWildcardNames": false},
	})
	sourceMust(t, err)
	src = changeLegacySource(t, src, func(driver nosql.DB) {
		sourceMust(t, driver.Set([]byte("authority_policies"), []byte(admin.DefaultAuthorityID), record))
	})
	snap, err := readSource(src)
	if err == nil || snap == nil || snap.AdminDigest == (registry.Digest{}) {
		t.Fatal("administrative custody evidence was not required")
	}
	src.Admin = &AdminEvidence{
		Freeze: src.Freeze, Inventory: snap.Inventory, Records: snap.AdminDigest,
		Approval: sha256.Sum256([]byte("protected inventory decision")),
	}
	approved, err := readSource(src)
	sourceMust(t, err)
	if approved.AdminApproval == (registry.Digest{}) || len(approved.adminRecords()) != 1 {
		t.Fatal("administrative attestation not bound")
	}
	src.Admin.Freeze[0] ^= 1
	if _, err := readSource(src); err == nil {
		t.Fatal("other freeze accepted")
	}
}
