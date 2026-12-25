// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"

	"github.com/google/uuid"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	admindb "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// AdminEvidence references the operator's authenticated, separately protected
// custody decision for the original administrative store. No administrator,
// webhook credentials or provisioner secrets are copied into the new archive.
// Freeze, Inventory and Records must match the exact preflight. Approval is
// the digest of the independently verified decision, not an access grant.
type AdminEvidence struct {
	Freeze    registry.Digest
	Inventory registry.Digest
	Records   registry.Digest
	Approval  registry.Digest
}

func (snap *sourceSnapshot) adminRecords() map[string][]byte {
	result := map[string][]byte{}
	for _, table := range admindb.TableNames() {
		for key, wire := range snap.Rows[string(table)] {
			h := sha256.New()
			sourceField(h, table)
			sourceField(h, []byte(key))
			value := sha256.Sum256(wire)
			result[string(h.Sum(nil))] = value[:]
		}
	}
	return result
}

func (snap *sourceSnapshot) checkAdministration(src Source) bool {
	records := snap.adminRecords()
	if len(records) == 0 {
		return src.Admin == nil
	}
	snap.AdminDigest = sourceInventory(Source{Format: "protected-administration/v1"}, sourceRows{securityAdmin: records})
	count := 0
	owner := ""
	for _, table := range admindb.TableNames() {
		for id, raw := range snap.Rows[string(table)] {
			count++
			row, ok := legacyAdminFields(raw)
			if !ok || id == "" || id != row["id"] || row["authorityID"] == "" {
				return false
			}
			if owner == "" {
				owner = row["authorityID"]
			}
			if owner != row["authorityID"] || owner != admin.DefaultAuthorityID &&
				(snap.Authority == uuid.Nil || snap.Authority.String() != owner) {
				return false
			}
			switch string(table) {
			case "admins":
				if row["subject"] == "" || snap.Rows["provisioners"][row["provisionerID"]] == nil {
					return false
				}
			case "provisioners":
				if row["name"] == "" {
					return false
				}
			case "authority_policies":
				if id != owner {
					return false
				}
			default:
				return false
			}
		}
	}
	proof := src.Admin
	if count != len(records) || proof == nil || proof.Freeze != src.Freeze || proof.Inventory != snap.Inventory ||
		proof.Records != snap.AdminDigest || proof.Approval == (registry.Digest{}) {
		return false
	}
	h := sha256.New()
	sourceField(h, []byte("protected-administration-evidence/v1"))
	for _, d := range []registry.Digest{proof.Freeze, proof.Inventory, proof.Records, proof.Approval} {
		sourceField(h, d[:])
	}
	snap.AdminApproval = registry.Digest(h.Sum(nil))
	return true
}

// Only identity fields are needed for offline attribution. Nested
// administrative content stays opaque and is bound by its exact bytes.
func legacyAdminFields(raw []byte) (map[string]string, bool) {
	if !json.Valid(raw) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return nil, false
	}
	fields := map[string]string{}
	seen := map[string]bool{}
	for decoder.More() {
		field, err := decoder.Token()
		key, ok := field.(string)
		if err != nil || !ok || seen[key] {
			return nil, false
		}
		seen[key] = true
		switch key {
		case "id", "authorityID", "provisionerID", "subject", "name":
			var value string
			if decoder.Decode(&value) != nil {
				return nil, false
			}
			fields[key] = value
		default:
			var skip json.RawMessage
			if decoder.Decode(&skip) != nil {
				return nil, false
			}
		}
	}
	return fields, true
}
