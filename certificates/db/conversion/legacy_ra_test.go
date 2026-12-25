// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ra"
)

// Persist an actual signed chain and the matching immutable terminal
// operation and index bytes. The reader has no RA service or writer.
func TestLegacyRAWitness(t *testing.T) {
	ca, leaf, rev, _ := legacyPublicMaterial(t)
	src := sealedSource(t, registry.Bolt, ca, leaf, nil, nil)
	block, _ := pem.Decode(ca)
	authority := uuid.NewString()
	raw := func(v any) []byte {
		data, err := json.Marshal(v)
		sourceMust(t, err)
		return data
	}
	hash := func() string { return ra.Fingerprint([]byte(uuid.NewString())) }
	role := legacyRole{
		LocalSchema: "bigfoot-local-1", Role: "classic", Version: 3, RAIdentity: authority, CAID: []byte(authority),
	}
	h := legacyRAHead{Authority: authority, Generation: hash(), Provisioner: "p1", Count: 1}
	rec := legacyRAOperation{
		Phase: "complete", Reservation: "55", TokenHash: hash(), PolicyHash: hash(), ApprovalHash: hash(),
		Receipt: ra.Receipt{
			Version: 1, Revision: 3, State: "ISSUED", ID: hash(), Digest: hash(), Authority: authority, Owner: uuid.NewString(),
			Provisioner: "p1", Module: "module", Profile: "classic", Issuer: ra.Fingerprint(block.Bytes),
			Action: "ISSUE", CSR: hash(), Serial: "55", Leaf: ra.Fingerprint(leaf),
			Chain: []string{base64.RawURLEncoding.EncodeToString(leaf), base64.RawURLEncoding.EncodeToString(block.Bytes)},
			At:    rev.RevokedAt.Format(time.RFC3339),
		},
	}
	id := rec.Receipt.ID
	op := "ra1:o:" + id
	table := []byte(legacyRoles)
	src = changeLegacySource(t, src, func(driver nosql.DB) {
		for k, v := range map[string][]byte{
			"authority": raw(role), "ra1:head": raw(h), op: raw(rec),
			"ra1:j:" + rec.TokenHash: []byte(id), "ra1:s:55": []byte(id),
		} {
			sourceMust(t, driver.Set(table, []byte(k), v))
		}
	})
	if _, err := readSource(src); err == nil {
		t.Fatal("RA accepted without independent journal")
	}
	src.WitnessPath = filepath.Join(src.WorkDir, "independent")
	witness, err := nosql.New(string(registry.Bolt), src.WitnessPath)
	sourceMust(t, err)
	sourceMust(t, witness.CreateTable(table))
	sourceMust(t, witness.Set(table, []byte("ra1:head"), raw(h)))
	sourceMust(t, witness.Set(table, []byte(op), []byte(ra.Fingerprint(raw(rec)))))
	sourceMust(t, witness.Close())
	src.WitnessSeal, err = SourceSeal(src.WitnessPath, registry.Bolt, src.Limits)
	sourceMust(t, err)
	snap, err := readSource(src)
	sourceMust(t, err)
	if len(snap.RA) != 1 || snap.RA[0].ID != id || snap.Authority.String() != authority || !src.unchanged() {
		t.Fatal("journal receipt or authority changed")
	}
	// A fully re-sealed witness with a dangling preparation still fails.
	witness, err = nosql.New(string(registry.Bolt), src.WitnessPath)
	sourceMust(t, err)
	sourceMust(t, witness.Set(table, []byte("ra1:prepared"), raw(h)))
	sourceMust(t, witness.Close())
	src.WitnessSeal, err = SourceSeal(src.WitnessPath, registry.Bolt, src.Limits)
	sourceMust(t, err)
	if _, err = readSource(src); err == nil || !src.unchanged() {
		t.Fatal("pending witness transition accepted or repaired")
	}
}
